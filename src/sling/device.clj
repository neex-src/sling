(ns sling.device
  "Device nodes from the node reference: the device profile trio and passkeys (WebAuthn).

    DeviceProfileCollectorNode  DeviceMatchNode  DeviceSaveNode
    WebAuthnRegistrationNode  WebAuthnDeviceStorageNode  WebAuthnAuthenticationNode

  Profiles are kept on the user under _meta/deviceProfiles, passkeys under
  _meta/webauthnDeviceProfiles. A passkey goes over the wire as the platform sends it
  (MetadataCallback plus the `webAuthnOutcome` hidden value) and its signature is really checked.
  Attestation is not. The relying party is the configured domain when the page is served under it,
  else the host the page came from, so a tenant's settings work on localhost."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [clojure.walk :as walk]
            [sling.engine :as engine]
            [sling.idm :as idm]
            [sling.jwt :as jwt]
            [sling.log :as log]
            [sling.nodes :as nodes])
  (:import (java.security MessageDigest SecureRandom)
           (java.util Arrays Base64)))

(defn- kept [user k] (vec (get-in user [:_meta k])))

(defn- keep! [{:keys [tenant session config]} user k entries]
  (idm/patch! (get-in tenant [:services :idm]) (nodes/identity-type tenant session config) (:_id user)
              [{:operation "replace" :field (str "/_meta/" (name k)) :value entries}]))

;; ---- device profile ------------------------------------------------------------------------

(def ^:private profile-key "forgeRock.device.profile")

(defmethod engine/run-node "DeviceProfileCollectorNode" [{:keys [config inputs]}]
  (if (seq inputs)
    (let [raw (str (:value (first inputs)))
          kb (or (parse-long (str (:maximumSize config))) 3)
          p (try (json/parse-string raw) (catch Exception _ nil))]
      (if (> (count (.getBytes raw "UTF-8")) (* 1024 kb))
        {:error (str "the device profile is over " kb " KB")}
        (cond-> {:outcome "outcome"} (map? p) (assoc :shared {profile-key p}))))
    {:callbacks [{:type "DeviceProfileCallback"
                  :args {:output {:metadata (boolean (:deviceMetadata config)) :location (boolean (:deviceLocation config))
                                  :message (str (nodes/localized (:message config)))}
                         :default ""}}]}))

(defn- seen-profile [session] (some-> (get-in session [:shared profile-key]) walk/keywordize-keys))

(defn- differences
  "How many attributes of two device metadata maps differ."
  [a b]
  (if (and (map? a) (map? b))
    (reduce + 0 (for [k (distinct (concat (keys a) (keys b)))] (differences (get a k) (get b k))))
    (if (= a b) 0 1)))

(defn- expired? [{:keys [lastSelectedDate]} days]
  (boolean (and lastSelectedDate days (pos? days) (< lastSelectedDate (* 1000 (- (jwt/now) (* days 86400)))))))

(defn- scripted-match
  "The node's own script decides, seeing the saved profiles through `deviceProfilesDao`."
  [{:keys [tenant session config all-inputs]} saved]
  (if-let [script (get-in tenant [:scripts (:script config)])]
    (let [dao (str "var deviceProfilesDao = {getDeviceProfiles: function () { var p = " (json/generate-string saved)
                   "; return typeof java === 'undefined' ? p : new java.util.ArrayList(p); }};")
          r (engine/run-node-script tenant session all-inputs script {:prelude-js dao})]
      (if (:error r) r (select-keys r [:outcome :shared :transient :callbacks])))
    {:error (str "script " (pr-str (:script config)) " not found")}))

(defmethod engine/run-node "DeviceMatchNode" [{:keys [session config] :as ctx}]
  (let [profiles (kept (nodes/the-user ctx) :deviceProfiles)]
    (if (:useScript config)
      (scripted-match ctx profiles)
      (let [seen (seen-profile session)
            saved (first (filter #(= (:identifier %) (:identifier seen)) profiles))]
        {:outcome (cond (or (nil? seen) (nil? saved) (expired? saved (:expiration config))) "unknownDevice"
                        (<= (differences (:metadata saved) (:metadata seen)) (or (:acceptableVariance config) 0)) "true"
                        :else "false")}))))

(defmethod engine/run-node "DeviceSaveNode" [{:keys [session config] :as ctx}]
  (let [u (nodes/the-user ctx)
        seen (seen-profile session)]
    (when (and u seen)
      (let [alias (get-in session [:shared (:variableName config)])
            device (cond-> (assoc seen :lastSelectedDate (* 1000 (jwt/now)))
                     alias (assoc :alias alias)
                     (false? (:saveDeviceMetadata config)) (dissoc :metadata)
                     (false? (:saveDeviceLocation config)) (dissoc :location))
            others (remove #(= (:identifier %) (:identifier seen)) (kept u :deviceProfiles))
            limit (:maxSavedProfiles config)
            ;; over the limit the least recently used go
            others (if (and limit (pos? limit))
                     (take (dec limit) (sort-by #(or (:lastSelectedDate %) 0) > others))
                     others)]
        (keep! ctx u :deviceProfiles (conj (vec others) device)))))
  {:outcome "outcome"})

;; ---- CBOR and authenticator data -----------------------------------------------------------

(defn- cbor
  "The CBOR item of `bs` at `i` as [value next-i]: what attestation objects and COSE keys use."
  [^bytes bs i]
  (let [b (bit-and (aget bs i) 0xff)
        low (bit-and b 0x1f)
        size (case low 24 1 25 2 26 4 27 8 0)
        n (if (zero? size) low (reduce (fn [n k] (+ (* 256 n) (bit-and (aget bs (+ i 1 k)) 0xff))) 0 (range size)))
        i (+ i 1 size)]
    (case (bit-shift-right b 5)
      0 [n i]
      1 [(- -1 n) i]
      2 [(Arrays/copyOfRange bs (int i) (int (+ i n))) (+ i n)]
      3 [(String. bs (int i) (int n) "UTF-8") (+ i n)]
      4 (reduce (fn [[v i] _] (let [[x i] (cbor bs i)] [(conj v x) i])) [[] i] (range n))
      5 (reduce (fn [[m i] _] (let [[k i] (cbor bs i), [x i] (cbor bs i)] [(assoc m k x) i])) [{} i] (range n))
      6 (cbor bs i)
      7 [(case (int n) 20 false 21 true nil) i])))

(defn- cose->jwk [k]
  (case (int (get k 1))
    2 {:kty "EC" :crv "P-256" :alg "ES256" :x (jwt/b64url (get k -2)) :y (jwt/b64url (get k -3))}
    3 {:kty "RSA" :alg "RS256" :n (jwt/b64url (get k -1)) :e (jwt/b64url (get k -2))}))

(defn- sha256 ^bytes [^bytes bs] (.digest (MessageDigest/getInstance "SHA-256") bs))

(defn- int8s
  "The page sends bytes as a list of signed numbers."
  ^bytes [s]
  (byte-array (map #(unchecked-byte (parse-long (str/trim %))) (str/split s #","))))

(defn- need [ok? why] (when-not ok? (throw (ex-info why {}))))

(defn- host [session]
  (some-> (get-in session [:request :headers "host"]) first (str/replace #":\d+$" "")))

(defn- under? [h domain] (and h domain (or (= h domain) (str/ends-with? h (str "." domain)))))

(defn- rp-id [config session]
  (let [want (not-empty (:relyingPartyDomain config))
        h (host session)]
    (if (under? h want) want (or h want "localhost"))))

(defn- check-client
  "clientDataJSON must be of this ceremony, carry the challenge and come from the relying party."
  [^String client-data type challenge rp config]
  (let [c (json/parse-string client-data true)]
    (need (= type (:type c)) (str "a " (:type c) " answer"))
    (need (= challenge (:challenge c)) "another challenge")
    (need (or (under? (.getHost (java.net.URI. (:origin c))) rp) (some #{(:origin c)} (:origins config)))
          (str "origin " (:origin c)))))

(defn- check-flags [^bytes auth-data rp config]
  (need (Arrays/equals (Arrays/copyOfRange auth-data 0 32) (sha256 (.getBytes ^String rp "UTF-8"))) "another relying party")
  (let [flags (aget auth-data 32)]
    (need (pos? (bit-and flags 0x01)) "no user presence")
    (when (= "REQUIRED" (:userVerificationRequirement config))
      (need (pos? (bit-and flags 0x04)) "no user verification"))))

;; ---- passkeys ------------------------------------------------------------------------------

(def ^:private rng (SecureRandom.))

(defn- challenge [] (let [b (byte-array 32)] (.nextBytes rng b) b))

(defn- b64 [^bytes bs] (.encodeToString (Base64/getEncoder) bs))

(defn- ceremony
  "Ask the page to talk to the authenticator, and remember the challenge it must sign."
  [^bytes c data]
  {:shared {"sling.challenge" (jwt/b64url c)}
   :callbacks [{:type "MetadataCallback" :args {:output {:data (assoc data :challenge (b64 c) :_type "WebAuthn")} :output-only true}}
               {:type "HiddenValueCallback" :args {:id "webAuthnOutcome" :value ""}}]})

(defn- answered
  "Run `verify` on the parts of the page's webAuthnOutcome."
  [{:keys [tenant inputs]} verify]
  (let [v (str (:value (first inputs)))
        ;; newer SDKs wrap the same string; the plain one starts with a `{` too
        v (if (str/includes? v "\"legacyData\"") (str (:legacyData (json/parse-string v true))) v)]
    (cond
      (= "unsupported" v) {:outcome "unsupported"}
      (str/starts-with? v "ERROR::") {:outcome "error" :shared {"WebAuthenticationDOMException" (subs v 7)}}
      :else (try (verify (str/split v #"::"))
                 (catch Exception e
                   (log/line (:services tenant) "passkey" (ex-message e))
                   {:outcome "failure"})))))

(defn- signed-bytes
  "A credential id as the platform lists it: signed byte values."
  [credential-id]
  (vec (.decode (Base64/getUrlDecoder) ^String credential-id)))

(defn- descriptors [user]
  (vec (for [d (kept user :webauthnDeviceProfiles)] {:type "public-key" :id (signed-bytes (:credentialId d))})))

(defn- descriptor-text
  "The same list in the string form older front ends parse."
  [ds]
  (str/join "," (for [{:keys [id]} ds]
                  (str "{ \"type\": \"public-key\", \"id\": new Int8Array([" (str/join "," id) "]).buffer }"))))

(defn- requirement [config] (str/lower-case (or (:userVerificationRequirement config) "preferred")))

(defn- timeout-ms [config] (str (* 1000 (or (:timeout config) 60))))

(defn- registration-request [config session user c]
  (let [rp (rp-id config session)
        algs (or (seq (:acceptedSigningAlgorithms config)) ["ES256" "RS256"])
        selection (cond-> {:userVerification (requirement config)}
                    (#{"PLATFORM" "CROSS_PLATFORM"} (:authenticatorAttachment config))
                    (assoc :authenticatorAttachment (str/replace (str/lower-case (:authenticatorAttachment config)) "_" "-"))
                    (:requiresResidentKey config) (assoc :residentKey "required" :requireResidentKey true))
        params (vec (for [a algs :let [n ({"ES256" -7 "RS256" -257} a)] :when n] {:type "public-key" :alg n}))
        excluded (if (:excludeCredentials config) (descriptors user) [])
        shown (some->> (not-empty (:displayNameSharedState config)) (get (:shared session)))]
    ;; each option goes out twice, as a string and as data: the platform SDK reads the strings
    (ceremony c {:_action "webauthn_registration"
                 :attestationPreference (str/lower-case (or (:attestationPreference config) "none"))
                 :userName (:userName user) :displayName (or (not-empty shown) (not-empty (:cn user)) (:userName user))
                 :userId (b64 (.getBytes (str (:_id user)) "UTF-8"))
                 :relyingPartyName (or (:relyingPartyName config) "ForgeRock")
                 :relyingPartyId (str "id: \"" rp "\",") :_relyingPartyId rp
                 :authenticatorSelection (json/generate-string selection) :_authenticatorSelection selection
                 :pubKeyCredParams (json/generate-string params) :_pubKeyCredParams params
                 :excludeCredentials (descriptor-text excluded) :_excludeCredentials excluded
                 :timeout (timeout-ms config) :supportsJsonResponse true})))

(defn- sign-count [^bytes auth-data]
  (reduce (fn [n i] (+ (* 256 n) (bit-and (aget auth-data i) 0xff))) 0 (range 33 37)))

(defn- credential [^bytes attestation cred-id rp config]
  (let [[o _] (cbor attestation 0)
        ^bytes a (get o "authData")]
    (check-flags a rp config)
    (need (pos? (bit-and (aget a 32) 0x40)) "no credential in the answer")
    (let [n (+ (* 256 (bit-and (aget a 53) 0xff)) (bit-and (aget a 54) 0xff))
          id (jwt/b64url (Arrays/copyOfRange a 55 (+ 55 n)))]
      (need (= id cred-id) "credential ids differ")
      {:credentialId id :publicKey (cose->jwk (first (cbor a (+ 55 n)))) :signCount (sign-count a)})))

(defn- outcome-id
  "The id the node's exported file lists under `_outcomes` for the outcome shown as `label`;
  `guess` when it lists none."
  [config label guess]
  (or (some #(when (= label (:displayName %)) (:id %)) (:_outcomes config)) guess))

(defn- full?
  "Whether one passkey more would pass the node's limit (0 or none: no limit)."
  [user {:keys [maxSavedDevices]}]
  (boolean (and maxSavedDevices (pos? maxSavedDevices) (>= (count (kept user :webauthnDeviceProfiles)) maxSavedDevices))))

(defn- store-passkey! [ctx user device]
  (keep! ctx user :webauthnDeviceProfiles (conj (kept user :webauthnDeviceProfiles) device)))

(defmethod engine/run-node "WebAuthnRegistrationNode" [{:keys [session config inputs] :as ctx}]
  (let [u (nodes/the-user ctx)
        ;; with the device data kept in state, the storage node does the saving and the limit
        later? (:postponeDeviceProfileStorage config)]
    (cond
      (nil? u) {:outcome "failure"}
      (empty? inputs) (registration-request config session u (challenge))
      :else
      (answered ctx (fn [[client-data attestation cred-id device-name]]
                      (let [rp (rp-id config session)
                            _ (check-client client-data "webauthn.create" (get-in session [:shared "sling.challenge"]) rp config)
                            device (assoc (credential (int8s attestation) cred-id rp config)
                                          :deviceName (or device-name "Passkey") :uuid (str (random-uuid)))]
                        (cond
                          later? {:outcome "success" :transient {"webauthnDeviceData" device}}
                          (full? u config) {:outcome (outcome-id config "Exceed Device Limit" "exceedDeviceLimit")}
                          :else (do (store-passkey! ctx u device) {:outcome "success"}))))))))

(defmethod engine/run-node "WebAuthnDeviceStorageNode" [{:keys [session config] :as ctx}]
  (let [u (nodes/the-user ctx)
        device (get-in session [:transient "webauthnDeviceData"])]
    (cond
      (not (and u device)) {:outcome "failure"}
      (full? u config) {:outcome (outcome-id config "Exceed Device Limit" "exceedDeviceLimit")}
      :else (do (store-passkey! ctx u device) {:outcome "success"}))))

(defn- authentication-request [config session user c]
  (let [rp (rp-id config session)
        allowed (descriptors user)]
    (ceremony c {:_action "webauthn_authentication"
                 :relyingPartyId (str "rpId: \"" rp "\",") :_relyingPartyId rp
                 :userVerification (requirement config)
                 :timeout (timeout-ms config)
                 :allowCredentials (descriptor-text allowed) :_allowCredentials allowed
                 :supportsJsonResponse true})))

(defn- handle-user
  "The passkey's name. The platform SDK stores the base64 text of the id as the handle, a page
  that decodes it first stores the id."
  [store type handle]
  (when (not-empty handle)
    (or (idm/read-obj store type handle)
        (try (idm/read-obj store type (String. (.decode (Base64/getDecoder) ^String handle) "UTF-8"))
             (catch IllegalArgumentException _ nil)))))

(defmethod engine/run-node "WebAuthnAuthenticationNode" [{:keys [tenant session config inputs] :as ctx}]
  ;; with a passkey that names its user nobody has to be identified first
  (let [u (nodes/the-user ctx)]
    (cond
      (and u (empty? (kept u :webauthnDeviceProfiles))) {:outcome "noDevice"}
      (empty? inputs) (authentication-request config session u (challenge))
      :else
      (answered ctx (fn [[client-data auth-data signature cred-id user-handle]]
                      (let [rp (rp-id config session)
                            type (nodes/identity-type tenant session config)
                            u (or u (handle-user (get-in tenant [:services :idm]) type user-handle))
                            device (first (filter #(= cred-id (:credentialId %)) (kept u :webauthnDeviceProfiles)))
                            a (int8s auth-data)]
                        (need device "a passkey this user does not have")
                        (check-client client-data "webauthn.get" (get-in session [:shared "sling.challenge"]) rp config)
                        (check-flags a rp config)
                        (need (jwt/signed-by? (:publicKey device)
                                              (byte-array (concat a (sha256 (.getBytes ^String client-data "UTF-8"))))
                                              (int8s signature))
                              "bad signature")
                        (let [n (sign-count a)]
                          (if (and (:detectSignCountMismatch config) (pos? n) (<= n (:signCount device 0)))
                            {:outcome (outcome-id config "Sign Count Mismatch" "signCountMismatch")}
                            (do (keep! ctx u :webauthnDeviceProfiles
                                       (mapv #(if (= cred-id (:credentialId %)) (assoc % :signCount n) %)
                                             (kept u :webauthnDeviceProfiles)))
                                (let [flag #(pos? (bit-and (aget a 32) %))]
                                  {:outcome "success"
                                   :shared {"username" (:userName u) "_id" (:_id u)
                                            "webauthnDeviceUuid" (:uuid device) "webauthnDeviceName" (:deviceName device)}
                                   :transient {"webauthnAssertionInfo"
                                               {"flags" {"UP" (flag 0x01) "UV" (flag 0x04) "BE" (flag 0x08)
                                                         "BS" (flag 0x10) "AT" (flag 0x40) "ED" (flag 0x80)}}}}))))))))))
