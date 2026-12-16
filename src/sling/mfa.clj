(ns sling.mfa
  "Second factors and suspended journeys, from the node reference:

    OneTimePasswordGeneratorNode  OneTimePasswordSmtpSenderNode  OneTimePasswordSmsSenderNode
    OneTimePasswordCollectorDecisionNode  OathRegistrationNode  OathDeviceStorageNode
    OathTokenVerifierNode  EmailSuspendNode

  Nothing leaves the machine: mail and SMS land in the outbox (GET /sling/outbox), with the
  code or the resume link. OATH is real TOTP/HOTP (RFC 6238/4226), so an authenticator app works;
  a test can compute the code itself with `totp`, or read the secret from the outbox.

  Assumed where the docs are silent: the generated OTP lives in transient `oneTimePassword` with
  shared `oneTimePasswordTimestamp`; OATH devices are kept on the user under
  _meta/oathDeviceProfiles (a new one waits in shared `oathDeviceProfile`, as documented); resume links are <public-url>/am/XUI/?realm=/<r>&suspendedId=<id>."
  (:require [clojure.string :as str]
            [sling.engine :as engine]
            [sling.idm :as idm]
            [sling.jwt :as jwt]
            [sling.outside :as outside])
  (:import (java.nio ByteBuffer)
           (java.security SecureRandom)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(def ^:private rng (SecureRandom.))

;; ---- OATH ----------------------------------------------------------------------------------

(def ^:private b32 "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

(defn base32 [^bytes bs]
  (let [bits (apply str (map #(let [s (Integer/toBinaryString (bit-and % 0xff))] (str (subs "00000000" (count s)) s)) bs))
        padded (str bits (subs "00000" 0 (mod (- 5 (mod (count bits) 5)) 5)))]
    (apply str (map #(nth b32 (Integer/parseInt (apply str %) 2)) (partition 5 padded)))))

(defn- hex->bytes [h] (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16)) (partition 2 h))))
(defn- bytes->hex [bs] (apply str (map #(format "%02x" (bit-and % 0xff)) bs)))

(defn hotp
  "RFC 4226 code for `secret-hex` at `counter`."
  [secret-hex counter digits alg]
  (let [mac (doto (Mac/getInstance alg) (.init (SecretKeySpec. (hex->bytes secret-hex) alg)))
        h (.doFinal mac (.array (.putLong (ByteBuffer/allocate 8) counter)))
        o (bit-and (aget h (dec (count h))) 0xf)
        bin (bit-or (bit-shift-left (bit-and (aget h o) 0x7f) 24) (bit-shift-left (bit-and (aget h (+ o 1)) 0xff) 16)
                    (bit-shift-left (bit-and (aget h (+ o 2)) 0xff) 8) (bit-and (aget h (+ o 3)) 0xff))
        code (str (mod bin (long (Math/pow 10 digits))))]
    (str (apply str (repeat (- digits (count code)) "0")) code)))

(defn- mac-alg [cfg] (case (:totpHashAlgorithm cfg) "HMAC_SHA256" "HmacSHA256" "HMAC_SHA512" "HmacSHA512" "HmacSHA1"))
(defn- digits
  "The code length: exports hold it as \"6\" or \"SIX_DIGITS\"."
  [cfg]
  (let [n (str (:passwordLength cfg))]
    (or (parse-long n) ({"EIGHT_DIGITS" 8} n) 6)))

(defn totp
  "The TOTP code for `secret-hex` now (or `step-offset` steps away)."
  ([secret-hex] (totp secret-hex {} 0))
  ([secret-hex cfg step-offset]
   (hotp secret-hex (+ (quot (jwt/now) (or (:totpTimeInterval cfg) 30)) step-offset) (digits cfg) (mac-alg cfg))))

(defn- users-of [tenant session]
  (let [r (get-in tenant [:trees (:journey session) :identityResource])]
    (if r (str/replace r #"^managed/" "") (str (get-in tenant [:services :realm] "alpha") "_user"))))

(defn- current-user [tenant session]
  (let [store (get-in tenant [:services :idm]) type (users-of tenant session)]
    (when store
      (or (some->> (get-in session [:shared "_id"]) (idm/read-obj store type))
          (some->> (get-in session [:shared "username"]) (idm/find-by store type :userName))))))

(defn- localized [m] (if (map? m) (or (:en m) (first (vals m))) m))

(def ^:private pending-device "oathDeviceProfile")

(defn- save-device! [tenant session user device]
  (idm/patch! (get-in tenant [:services :idm]) (users-of tenant session) (:_id user)
              [{:operation "replace" :field "/_meta/oathDeviceProfiles"
                :value (conj (vec (get-in user [:_meta :oathDeviceProfiles])) device)}]))

(defmethod engine/run-node "OathRegistrationNode" [{:keys [tenant session config inputs]}]
  (let [u (current-user tenant session)]
    (cond
      (nil? u) {:outcome "failureOutcome"}
      (seq inputs) (if (:postponeDeviceProfileStorage config)
                     {:outcome "successOutcome"}   ; OathDeviceStorageNode saves it
                     (do (save-device! tenant session u (get-in session [:shared pending-device]))
                         {:outcome "successOutcome" :shared {pending-device nil}}))
      :else
      (let [secret (bytes->hex (let [b (byte-array (max 20 (quot (or (:minSharedSecretLength config) 32) 2)))] (.nextBytes rng b) b))
            label (or (when (= "EMAIL_ADDRESS" (:accountName config)) (not-empty (:mail u))) (:userName u))
            issuer (or (:issuer config) "ForgeRock")
            counted? (= "HOTP" (:algorithm config))
            uri (str "otpauth://" (if counted? "hotp" "totp") "/" issuer ":" label
                     "?secret=" (base32 (hex->bytes secret)) "&issuer=" issuer "&digits=" (digits config)
                     (if counted? "&counter=0" (str "&period=" (or (:totpTimeInterval config) 30))))
            device (cond-> {:uuid (str (random-uuid)) :deviceName "OATH Device" :sharedSecret secret
                            :algorithm (if counted? "HOTP" "TOTP") :digits (digits config)}
                     counted? (assoc :counter 0))]
        (outside/send-mail! (:services tenant) {:kind "oath-registration" :to (:userName u) :uri uri :secret secret})
        {:shared {pending-device device}
         :callbacks [{:type "TextOutputCallback"
                      :args {:messageType 0 :message (or (not-empty (localized (:scanQRCodeMessage config)))
                                                         "Scan the QR code image below with the ForgeRock Authenticator app to register your device with your login.")}}
                     {:type "HiddenValueCallback" :args {:id "mfaDeviceRegistration" :value uri}}
                     {:type "ConfirmationCallback" :args {:prompt "" :options ["Next"]}}]}))))

(defmethod engine/run-node "OathDeviceStorageNode" [{:keys [tenant session]}]
  (let [u (current-user tenant session)
        device (get-in session [:shared pending-device])]
    (if (and u device)
      (do (save-device! tenant session u device)
          {:outcome "successOutcome" :shared {pending-device nil}})
      {:outcome "failureOutcome"})))

(defn- matched
  "`device` when `code` is one of its codes: an HOTP device comes back with its counter moved past it."
  [config code {:keys [sharedSecret counter] :as device}]
  (let [alg (mac-alg config)
        n (or (:digits device) 6)]
    (if counter
      (some (fn [c] (when (= code (hotp sharedSecret c n alg)) (assoc device :counter (inc c))))
            (range counter (+ counter (or (:hotpWindowSize config) 100))))
      (let [steps (or (:totpTimeSteps config) 2)
            now (quot (jwt/now) (or (:totpTimeInterval config) 30))]
        (when (some #(= code (hotp sharedSecret (+ now %) n alg)) (range (- steps) (inc steps)))
          device)))))

(defmethod engine/run-node "OathTokenVerifierNode" [{:keys [tenant session config inputs]}]
  (let [u (current-user tenant session)
        devices (vec (get-in u [:_meta :oathDeviceProfiles]))]
    (cond
      (empty? devices) {:outcome "notRegisteredOutcome" :shared {"mfaMethod" "oath"}}
      (seq inputs)
      (let [code (str (:value (first inputs)))
            [i used] (some (fn [[i d]] (some->> (matched config code d) (vector i))) (map-indexed vector devices))]
        (when (:counter used)
          (idm/patch! (get-in tenant [:services :idm]) (users-of tenant session) (:_id u)
                      [{:operation "replace" :field "/_meta/oathDeviceProfiles" :value (assoc devices i used)}]))
        {:outcome (if used "successOutcome" "failureOutcome")})
      :else {:callbacks [{:type "NameCallback" :args {:prompt "Enter verification code"}}
                         {:type "ConfirmationCallback" :args {:prompt "" :options ["Submit"]}}]})))

;; ---- one-time passwords by mail and SMS ----------------------------------------------------

(defmethod engine/run-node "OneTimePasswordGeneratorNode" [{:keys [config]}]
  (let [n (or (:length config) 8)
        code (apply str (repeatedly n #(.nextInt rng 10)))]
    {:outcome "outcome" :transient {"oneTimePassword" code} :shared {"oneTimePasswordTimestamp" (jwt/now)}}))

(defn- send-otp [kind addr-key default-attr {:keys [tenant session config]}]
  (let [u (current-user tenant session)
        profile (fn [attr] (let [k (keyword attr)] (or (get u k) (get-in session [:shared "objectAttributes" k]))))
        attr (or (not-empty (get config addr-key)) default-attr)
        ;; a text message is a mail to the carrier's gateway
        to (when-let [a (profile attr)]
             (if (= kind "sms")
               (str a "@" (or (some-> (not-empty (:mobileCarrierAttributeName config)) profile not-empty) "txt.att.net"))
               a))
        code (get-in session [:transient "oneTimePassword"])]
    (if (and to code)
      (do (outside/send-mail! (:services tenant)
                              {:kind kind :to to :from (:fromEmailAddress config) :otp code
                               :subject (localized (or (:smsSubject config) (:emailSubject config)))
                               :body (str/replace (or (localized (or (:smsContent config) (:emailContent config))) "Your one-time password: {{OTP}}") "{{OTP}}" code)})
          {:outcome "outcome"})
      {:error (str "no " (if (= kind "sms") "phone number" "mail address") " or no generated password to send")})))

(defmethod engine/run-node "OneTimePasswordSmtpSenderNode" [ctx] (send-otp "email" :emailAttribute "mail" ctx))
(defmethod engine/run-node "OneTimePasswordSmsSenderNode" [ctx]
  (send-otp "sms" :mobilePhoneAttributeName "telephoneNumber" ctx))

(defmethod engine/run-node "OneTimePasswordCollectorDecisionNode" [{:keys [config session inputs]}]
  (if (seq inputs)
    (let [fresh? (< (- (jwt/now) (or (get-in session [:shared "oneTimePasswordTimestamp"]) 0)) (* 60 (or (:passwordExpiryTime config) 5)))]
      {:outcome (if (and fresh? (= (str (:value (first inputs))) (get-in session [:transient "oneTimePassword"]))) "true" "false")})
    {:callbacks [{:type "PasswordCallback" :args {:prompt "One Time Password"}}]}))

;; ---- Email Suspend -------------------------------------------------------------------------

(defn- render [tpl obj]
  (str/replace (or tpl "") #"\{\{\s*object\.([\w.]+)\s*\}\}" (fn [[_ k]] (str (get-in obj (map keyword (str/split k #"\.")))))))

(defmethod engine/run-node "EmailSuspendNode" [{:keys [tenant session config]}]
  (if (:resumed session)
    {:outcome "outcome"}
    (let [u (when (:objectLookup config) (current-user tenant session))
          attr (keyword (or (:emailAttribute config) "mail"))
          to (or (get u attr) (get-in session [:shared "objectAttributes" attr]) (get-in session [:shared (name attr)]))
          id (str/replace (str (random-uuid)) "-" "")
          realm (get-in tenant [:services :realm] "alpha")
          uri (str (get-in tenant [:services :public-url]) "/am/XUI/?realm=/" realm "&suspendedId=" id)
          tpl (get-in tenant [:email-templates (:emailTemplateName config)])
          obj (merge (get-in session [:shared "objectAttributes"]) u {:resumeURI uri})]
      (if-not to
        {:error (str "no " (name attr) " to send the " (:emailTemplateName config) " mail to")}
        (do (outside/send-mail! (:services tenant) {:kind "email" :to to :template (:emailTemplateName config)
                                                    :subject (localized (:subject tpl)) :resumeURI uri
                                                    :body (render (localized (:message tpl)) obj)})
            {:suspend {:id id :message (localized (:emailSuspendMessage config))
                       :minutes (:suspendDuration config)}})))))
