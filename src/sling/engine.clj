(ns sling.engine
  "Walks a journey the way the docs describe: from entryNodeId along `connections`, one node
  at a time, pausing whenever a node asks the client for callbacks and picking up again when
  the answers arrive. A session is plain data, so a test can hold one, inspect it and resume it.

  Node types implemented: UsernameCollectorNode, PasswordCollectorNode, DataStoreDecisionNode,
  ScriptedDecisionNode, InnerTreeEvaluatorNode, plus the Success and Failure terminals.
  Any other nodeType fails the journey and says so: nothing is silently skipped.

  Results: {:status :callbacks|:suspended|:success|:failure, :callbacks [wire], :session s, :reason str}.
  A node may suspend the journey ({:suspend {:id :message}}); resume-suspended picks it up again.
  Wire callbacks have the shape /json/authenticate sends (type, output[], input[] named IDTokenN)."
  (:require [clojure.string :as str]
            [sling.idm :as idm]
            [sling.log :as log]
            [sling.script :as script]))

(def success-id "70e691a5-1e33-4ac3-a356-e7b6d60d92e0")
(def failure-id "e301438c-0bd0-429c-ab0c-66126501069a")
(def ^:private step-limit 200)

;; ---- callbacks on the wire -------------------------------------------------------------------

(defn- out [& kvs] (mapv (fn [[k v]] {:name k :value v}) (partition 2 kvs)))

(defn- wire-one [{:keys [type args]} n]
  (let [in (fn [v] [{:name (str "IDToken" n) :value v}])]
    (case type
      "NameCallback" {:type type :output (out "prompt" (:prompt args)) :input (in (:default args))}
      "PasswordCallback" {:type type :output (out "prompt" (:prompt args)) :input (in "")}
      "TextInputCallback" {:type type :output (out "prompt" (:prompt args) "defaultText" (:default args)) :input (in (:default args))}
      "TextOutputCallback" {:type type :output (out "message" (:message args) "messageType" (str (:messageType args)))}
      "HiddenValueCallback" {:type type :output (out "value" (:value args) "id" (:id args)) :input (in (:value args))}
      "ChoiceCallback" {:type type :output (out "prompt" (:prompt args) "choices" (:choices args) "defaultChoice" (:defaultChoice args))
                        :input (in (:defaultChoice args))}
      "ConfirmationCallback" {:type type :output (out "prompt" (:prompt args) "messageType" 0 "options" (:options args)
                                                    "optionType" -1 "defaultOption" (or (:defaultOption args) 0))
                              :input (in (or (:defaultOption args) 0))}
      ;; the platform callbacks (ValidatedCreate*, *AttributeInputCallback ...): output as the node gives it
      (cond-> {:type type :output (mapv (fn [[k v]] {:name (name k) :value v}) (:output args))}
        (not (:output-only args))
        (assoc :input (cond-> (in (:default args))
                        ;; the SDKs set this to check a value without going on
                        (str/starts-with? type "Validated") (conj {:name (str "IDToken" n "validateOnly") :value false})))))))

(defn- wire [specs]
  (loop [specs specs n 1 acc []]
    (if-let [s (first specs)]
      (let [w (wire-one s n)]
        (recur (rest specs) (if (:input w) (inc n) n) (conj acc w)))
      acc)))

(defn- answers
  "Pair the client's answers with the callbacks asked for, in order. Output-only ones carry no
  value and are marked :output; nodes see only the others, scripts see all (a script that only
  showed text still knows it is being resumed)."
  [pending client]
  (vec (for [[spec cb] (map vector pending client)
             :let [output? (or (= "TextOutputCallback" (:type spec)) (get-in spec [:args :output-only]))]]
         (cond-> {:type (:type spec) :value (when-not output? (some-> cb :input first :value))}
           output? (assoc :output true)
           (= "HiddenValueCallback" (:type spec)) (assoc :id (get-in spec [:args :id]))
           (get-in spec [:args :output :name]) (assoc :name (get-in spec [:args :output :name]))
           (contains? #{true "true"} (some-> cb :input second :value)) (assoc :validate-only true)
           (:child spec) (assoc :child (:child spec))))))

;; ---- nodes -----------------------------------------------------------------------------------

(defmulti run-node
  "Run one node. ctx: {:type :config :tenant :session :inputs}. Returns one of
  {:outcome s} | {:callbacks [spec]} | {:error s}, and may add :shared :transient :props :message."
  :type)

(defmethod run-node :default [{:keys [type]}]
  {:error (str "node type " type " is not implemented in sling")})

(defmethod run-node "UsernameCollectorNode" [{:keys [inputs]}]
  (if (seq inputs)
    {:outcome "outcome" :shared {"username" (:value (first inputs))}}
    {:callbacks [{:type "NameCallback" :args {:prompt "User Name"}}]}))

(defmethod run-node "PasswordCollectorNode" [{:keys [inputs]}]
  (if (seq inputs)
    {:outcome "outcome" :transient {"password" (:value (first inputs))}}
    {:callbacks [{:type "PasswordCallback" :args {:prompt "Password"}}]}))

(defmethod run-node "DataStoreDecisionNode" [{:keys [tenant session]}]
  (let [user (get-in session [:shared "username"])
        pw (get-in session [:transient "password"])
        {:keys [idm realm]} (:services tenant)
        known (if idm
                (idm/find-by idm (str realm "_user") :userName user)
                (get-in tenant [:services :users user]))]
    {:outcome (if (and known (some? pw) (= pw (:password known))) "true" "false")}))

(defn libraries
  "The realm's library scripts by name, for `require`; one read from a file says so to the debugger."
  [tenant]
  (into {} (for [{:keys [meta source file]} (vals (:scripts tenant)) :when (= "LIBRARY" (:context meta))]
             [(:name meta) (cond-> source file (str "\n//# sourceURL=" (script/url file)))])))

(defn run-node-script
  "Run a tenant script on the journey's state, as a node does, and log what it said."
  [tenant session all-inputs {:keys [source meta file]} opts]
  (let [r (if (= "GROOVY" (:language meta))
            {:error (str "script " (pr-str (:name meta)) " is Groovy, which sling does not run")}
            (script/run-script source
                               {:shared (:shared session) :transient (:transient session)
                                :request (:request session) :existing-session (:existing session)
                                :callbacks (or all-inputs [])}
                               (assoc (:services tenant) :libraries (libraries tenant))
                               (merge {:legacy (= "1.0" (:evaluatorVersion meta)) :name (:name meta) :file file} opts)))]
    (doseq [{:keys [level message]} (:logs r)]
      (log/line (:services tenant) "script" (:name meta) level message))
    r))

(defmethod run-node "ScriptedDecisionNode" [{:keys [tenant session config all-inputs]}]
  (if-let [{:keys [meta] :as found} (get-in tenant [:scripts (:script config)])]
    (let [r (run-node-script tenant session all-inputs found {})
          allowed (set (or (:outcomes config) ["true" "false"]))
          a (:action r)]
      (cond
        (:error r) {:error (:error r) :logs (:logs r)}
        (and (:outcome r) (not (allowed (:outcome r))))
        {:error (str "script went to outcome " (pr-str (:outcome r)) ", node allows " (pr-str (sort allowed)))
         :logs (:logs r)}
        (:outcome r) {:outcome (:outcome r) :shared (:shared r) :transient (:transient r) :logs (:logs r)
                      :props (:sessionProps a) :message (:errorMessage a)}
        (seq (:callbacks r)) {:callbacks (:callbacks r) :shared (:shared r) :transient (:transient r)}
        :else {:error "script finished without action.goTo(...) and without a callback" :logs (:logs r)}))
    {:error (str "script " (pr-str (:script config)) " not found")}))

;; ---- the walk --------------------------------------------------------------------------------

(defn- tree-of [t s] (get-in t [:trees (:journey s)]))

(defn- fail [s reason] {:status :failure :reason reason :session s})

(defn- step!
  "Add one node's result to the trace, and say it."
  [s t entry]
  (log/event (:services t) "journey" (dissoc entry :logs)
             (get-in t [:services :realm]) (:journey entry) (pr-str (:node entry))
             "->" (or (:outcome entry) (str "ERROR " (:error entry))))
  (update s :trace (fnil conj []) entry))

(defn- goto-outcome
  "Follow `outcome` from the current node. Returns the session at the next node, or ::dead-end."
  [t s outcome]
  (if-let [nxt (get-in (tree-of t s) [:nodes (keyword (:node s)) :connections (keyword outcome)])]
    (assoc s :node nxt)
    ::dead-end))

(defn- advance [t s inputs]
  (loop [s s inputs inputs steps 0]
    (let [node (:node s)]
      (cond
        (> steps step-limit) (fail s (str "stopped after " step-limit " steps: loop in journey?"))

        (#{success-id failure-id} node)
        (let [outcome (if (= node success-id) "true" "false")]
          (if-let [frame (peek (:stack s))]
            (let [s' (-> s (assoc :journey (:journey frame) :node (:node frame)) (update :stack pop))
                  nxt (goto-outcome t s' outcome)]
              (if (= ::dead-end nxt)
                (fail s' (str "inner journey ended " outcome " but node " (:node frame) " has no such connection"))
                (recur nxt nil (inc steps))))
            (if (= node success-id)
              {:status :success :session s}
              (fail s (str "reached the Failure node after " (pr-str (:node (peek (:trace s))))
                           (when-let [m (:error-message s)] (str ": " m)))))))

        :else
        (let [nd (get-in (tree-of t s) [:nodes (keyword node)])
              type (:nodeType nd)
              cfg (get-in t [:nodes node])
              name (or (:displayName nd) node)]
          (if (nil? nd)
            (fail s (str "node " node " is not in journey " (:journey s)))
            (if (= type "InnerTreeEvaluatorNode")
              (if-let [inner (get-in t [:trees (:tree cfg)])]
                (recur (-> s
                           (update :stack conj {:journey (:journey s) :node node})
                           (assoc :journey (:tree cfg) :node (:entryNodeId inner)))
                       nil (inc steps))
                (fail s (str "inner journey " (pr-str (:tree cfg)) " does not exist")))
              (let [;; an outcome somebody set by hand, once: the node does not run
                    forced (get (:forced s) node)
                    s (cond-> s forced (update :forced dissoc node))
                    r (if forced
                        {:outcome forced}
                        (run-node {:type type :config cfg :tenant t :session s
                                   :inputs (vec (remove :output inputs)) :all-inputs inputs}))]
                (cond
                  (:error r) (fail (step! s t {:journey (:journey s) :node name :id node :error (:error r)})
                                   (str name ": " (:error r)))

                  (:suspend r)
                  (let [s' (-> s (update :shared merge (:shared r)) (update :transient merge (:transient r))
                               (assoc :pending nil)
                               (dissoc :resumed))]
                    {:status :suspended :suspend (:suspend r) :session s'
                     :callbacks (wire [{:type "SuspendedTextOutputCallback"
                                        :args {:output {:message (get-in r [:suspend :message]) :messageType "0"} :output-only true}}])})

                  (:callbacks r)
                  (let [s' (-> s (update :shared merge (:shared r)) (update :transient merge (:transient r))
                               (assoc :pending (:callbacks r)))]
                    (cond-> {:status :callbacks :callbacks (wire (:callbacks r)) :session s'}
                      (:page r) (assoc :page (:page r))))

                  :else
                  (let [s' (-> s
                               (update :shared merge (:shared r))
                               (update :transient merge (:transient r))
                               (update :props merge (:props r))
                               (update :session-limits merge (:session-limits r))
                               (cond-> (:message r) (assoc :error-message (:message r))
                                       (:failure-url r) (assoc :failure-url (:failure-url r))
                                       (:cookies r) (update :cookies (fnil into []) (:cookies r)))
                               (assoc :pending nil)
                               (step! t (cond-> {:journey (:journey s) :node name :id node :outcome (:outcome r)}
                                          forced (assoc :forced true)
                                          (seq (:logs r)) (assoc :logs (:logs r)))))
                        nxt (goto-outcome t s' (:outcome r))]
                    (if (= ::dead-end nxt)
                      (fail s' (str name ": no connection for outcome " (pr-str (:outcome r))))
                      (recur nxt nil (inc steps)))))))))))))

(defn- ended
  "Say how a journey ended; a result that still waits for the client passes through."
  [t journey {:keys [status reason] :as res}]
  (when (#{:success :failure} status)
    (log/event (:services t) "journey" {:journey journey :status status :reason reason}
               (get-in t [:services :realm]) journey (name status) reason))
  res)

(defn start
  "Begin `journey` for a request {:headers {name [v]} :parameters {name [v]} :cookies {name v}
  :existing {property value}} (:existing: the session the caller already has). `extra` goes into
  the session it starts with (:shared, :forced {node-id outcome})."
  ([t journey request] (start t journey request nil))
  ([t journey request extra]
   (let [tree (get-in t [:trees journey])]
     (ended t journey
            (if (or (nil? tree) (false? (:enabled tree)))
              (fail nil "Tree does not exist")
              (advance t (merge {:journey journey :node (:entryNodeId tree) :stack [] :shared {} :transient {} :props {}
                                 :existing (:existing request {})
                                 :request (merge {:headers {} :parameters {} :cookies {}} (dissoc request :existing)) :trace []}
                                extra)
                       nil))))))

(defn resume
  "Continue a session that is waiting for callbacks. `client` is the callbacks array the client posted back."
  [t session client]
  (ended t (:journey session) (advance t session (answers (:pending session) client))))

(defn resume-suspended
  "Continue a session a node suspended (Email Suspend): that node runs again and sees :resumed."
  [t session]
  (ended t (:journey session) (advance t (assoc session :resumed true) nil)))

(defn answer
  "Test helper: fill the first input of each wire callback in order from `values`, in the client's JSON shape."
  [wire-callbacks values]
  (loop [cbs wire-callbacks vs values acc []]
    (if-let [cb (first cbs)]
      (if (seq (:input cb))
        (recur (rest cbs) (rest vs) (conj acc (assoc-in cb [:input 0 :value] (first vs))))
        (recur (rest cbs) vs (conj acc cb)))
      acc)))
