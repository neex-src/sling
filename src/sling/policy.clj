(ns sling.policy
  "What a managed object's properties must satisfy, checked as IDM does: the `policies` and
  `required` list of the managed object schema, and for `password` the validators of the realm's
  password policy export (fieldPolicy/<type>). Failures come in the shape /openidm/policy and the
  validated callbacks use. The dictionary validator is not checked: its word list is the
  platform's."
  (:require [clojure.string :as str]))

(defn- blank-value? [v] (or (nil? v) (and (string? v) (str/blank? v)) (and (coll? v) (empty? v))))

(defn- values-of [v] (cond (string? v) [v] (sequential? v) (filter string? v) :else []))

(defn- as-list [v] (if (string? v) (remove str/blank? (str/split v #"\s*,\s*")) (seq v)))

(defn- longest-run [s] (apply max 0 (map count (partition-by identity s))))

(defn- character-sets-met?
  "Sets are \"<min>:<characters>\"; a set with min 0 counts only towards minCharacterSets."
  [{:keys [characterSet minCharacterSets allowUnclassifiedCharacters]} v]
  (let [sets (for [s characterSet
                   :let [[n chars] (str/split s #":" 2)]]
               [(parse-long n) (set chars)])
        hits (for [[n chars] sets] [n (count (filter chars v))])]
    (and (every? (fn [[n found]] (>= found n)) hits)
         (>= (count (filter (fn [[n found]] (>= found (max 1 n))) hits)) (or minCharacterSets 0))
         (or (not= false allowUnclassifiedCharacters)
             (every? (fn [c] (some #(contains? (second %) c) sets)) v)))))

(defn- attribute-inside?
  "Whether the password `v` gives away another attribute of `obj`."
  [{:keys [matchAttribute checkSubstrings minSubstringLength testReversedPassword]} v obj]
  (let [lower str/lower-case
        passwords (cond-> [(lower v)] testReversedPassword (conj (lower (str/reverse v))))
        attrs (or (seq (map keyword matchAttribute)) (remove #{:password :_id :_rev} (keys obj)))
        n (max 1 (or minSubstringLength 5))]
    (some (fn [value]
            (let [value (lower value)
                  parts (if (and checkSubstrings (> (count value) n))
                          (for [i (range (- (count value) (dec n)))] (subs value i (+ i n)))
                          [value])]
              (some (fn [p] (some #(if checkSubstrings (str/includes? % p) (= % p)) passwords))
                    (remove str/blank? parts))))
          (mapcat #(values-of (get obj %)) attrs))))

(defn- validator-rule
  "One validator of a password policy export as {:id :requirement :params :ok? (fn [value obj])}."
  [{:keys [type] :as c}]
  (let [rule (fn [requirement params ok?] {:id type :requirement requirement :params params :ok? ok?})]
    (case type
      "length-based"
      (let [{lo :minPasswordLength hi :maxPasswordLength} c]
        (rule "LENGTH_BASED" {:min-password-length lo :max-password-length hi}
              (fn [v _] (and (>= (count v) (or lo 0)) (or (not hi) (zero? hi) (<= (count v) hi))))))
      "character-set"
      (rule "CHARACTER_SET" {:character-sets (:characterSet c) :min-character-sets (:minCharacterSets c)
                             :allow-unclassified-characters (:allowUnclassifiedCharacters c)}
            (fn [v _] (character-sets-met? c v)))
      "repeated-characters"
      (let [n (or (:maxConsecutiveLength c) 0)]
        (rule "REPEATED_CHARACTERS" {:max-consecutive-length n}
              (fn [v _] (or (zero? n) (<= (longest-run (if (:caseSensitiveValidation c) v (str/lower-case v))) n)))))
      "unique-characters"
      (let [n (or (:minUniqueCharacters c) 0)]
        (rule "UNIQUE_CHARACTERS" {:min-unique-characters n}
              (fn [v _] (or (zero? n) (>= (count (distinct (if (:caseSensitiveValidation c) v (str/lower-case v)))) n)))))
      "attribute-value"
      (rule "ATTRIBUTE_VALUE" {} (fn [v obj] (not (attribute-inside? c v obj))))
      nil)))

(defn- schema-rule
  "One `policies` entry of a schema property as a rule."
  [{:keys [policyId params]} prop taken?]
  (let [rule (fn [requirement ok?] {:id policyId :requirement requirement :params (or params {}) :ok? ok?})
        counting (fn [pred k] (fn [v _] (>= (count (filter pred (str v))) (or (k params) 1))))]
    (case policyId
      ("required" "not-empty") (rule "REQUIRED" (fn [v _] (not (blank-value? v))))
      "minimum-length" (rule "MIN_LENGTH" (fn [v _] (>= (count v) (:minLength params 0))))
      "maximum-length" (rule "MAX_LENGTH" (fn [v _] (<= (count v) (:maxLength params Long/MAX_VALUE))))
      "at-least-X-capitals" (rule "AT_LEAST_X_CAPITAL_LETTERS" (counting #(Character/isUpperCase ^char %) :numCaps))
      "at-least-X-numbers" (rule "AT_LEAST_X_NUMBERS" (counting #(Character/isDigit ^char %) :numNums))
      "cannot-contain-others"
      (rule "CANNOT_CONTAIN_OTHERS"
            (fn [v obj] (not-any? (fn [other] (some #(str/includes? (str/lower-case v) (str/lower-case %))
                                                    (remove str/blank? (values-of (get obj (keyword other))))))
                                  (as-list (:disallowedFields params)))))
      "cannot-contain-characters"
      (rule "CANNOT_CONTAIN_CHARACTERS" (fn [v _] (not-any? #(str/includes? (str v) %) (as-list (:forbiddenChars params)))))
      "valid-email-address-format"
      (rule "VALID_EMAIL_ADDRESS_FORMAT" (fn [v _] (boolean (re-matches #"[^@\s]+@[^@\s]+\.[^@\s]+" (str v)))))
      "unique" (rule "UNIQUE" (fn [v _] (not (and taken? (taken? prop v)))))
      nil)))

(defn- schema [tenant type] (get-in tenant [:managed-schemas type :schema]))

(defn- rules [tenant type prop taken?]
  (let [s (schema tenant type)
        declared (keep #(schema-rule % prop taken?) (get-in s [:properties prop :policies]))]
    (concat
     declared
     (when (and (some #{(name prop)} (:required s)) (not-any? #(= "REQUIRED" (:requirement %)) declared))
       [(schema-rule {:policyId "required"} prop nil)])
     (when (= :password prop)
       (for [v (get-in tenant [:idm-config (str "fieldPolicy/" type) :validator])
             :when (not= false (:enabled v))
             :let [r (validator-rule v)] :when r] r)))))

(defn required [tenant type] (mapv keyword (:required (schema tenant type))))

(defn failures
  "What `obj` fails among the properties `props` of managed type `type`:
  [{:property name :policyRequirements [{:policyRequirement r :params {}}]}], empty when fine.
  `taken?` (fn [prop value]) says whether another object has the value already. A property
  without a value fails only REQUIRED."
  [tenant type obj props taken?]
  (vec (for [prop (distinct props)
             :let [value (get obj prop)
                   failed (for [{:keys [requirement params ok?]} (rules tenant type prop taken?)
                                :when (if (nil? value) (= "REQUIRED" requirement) true)
                                :when (not (ok? value obj))]
                            {:policyRequirement requirement :params params})]
             :when (seq failed)]
         {:property (name prop) :policyRequirements (vec failed)})))

(defn requirements
  "What a property asks for, as /openidm/policy and the validated callbacks describe it."
  [tenant type prop]
  (let [all (rules tenant type prop nil)]
    {:name (name prop)
     :policyRequirements (mapv :requirement all)
     :policies (vec (for [{:keys [id requirement params]} all]
                      {:policyId id :params params :policyRequirements [requirement]}))}))

(defn properties
  "The properties of `type` that have any requirement."
  [tenant type]
  (vec (for [prop (distinct (concat (keys (:properties (schema tenant type))) (required tenant type) [:password]))
             :when (seq (rules tenant type prop nil))]
         prop)))
