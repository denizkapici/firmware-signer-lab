----------------------------- MODULE Approval -----------------------------
(***************************************************************************)
(* The approval protocol of firmware-signer-lab (v0.17), as TLC checks it. *)
(*                                                                         *)
(* Devices sign only what a person approves on the secure element's own    *)
(* screen; each signature carries the device's counter. A host collects    *)
(* signatures and accepts an operation once a quorum of devices approved   *)
(* it; it appends the receipt to the transparency log. The deployment      *)
(* target deploys an operation through its gate.                           *)
(*                                                                         *)
(* The host is the attacker's: it requests any operation (also ones nobody *)
(* wants), sees every signature, writes any receipt it can build into the  *)
(* log, and can roll its database back (threat T7). The devices, the       *)
(* persons and the gate are trusted. See docs/formal-verification.md.      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Devices,    \* the enrolled devices
    Ops,        \* operations the host can ask for
    Wanted,     \* the ones the persons at the devices approve
    Required,   \* the policy: this many different devices per operation
    MaxCounter, \* bound on each device's counter, to keep the model finite
    Gated       \* TRUE: the target checks receipts itself (v0.13, v0.14)

ASSUME Wanted \subseteq Ops /\ Required \in 1..Cardinality(Devices)

None == "none"

VARIABLES
    shown,      \* shown[d]: the operation on device d's screen, or None
    counter,    \* counter[d]: the last counter device d used
    sigs,       \* every signature any device made: [dev, op, ctr]
    hostUsed,   \* operations the host database marks as consumed
    hostLast,   \* hostLast[d]: highest counter the host accepted from d
    log,        \* receipts in the transparency log
    gateUsed,   \* operations the target deployed (its own state file)
    gateLast,   \* gateLast[d]: highest counter the target accepted from d
    deploys     \* deploys[o]: how often o was deployed (history)

vars == <<shown, counter, sigs, hostUsed, hostLast, log, gateUsed, gateLast,
          deploys>>

Sig == [dev : Devices, op : Ops, ctr : 1..MaxCounter]

(* A receipt: an operation and signatures for it from Required or more     *)
(* different devices, all made by the devices.                             *)
Receipts(o) ==
    { r \in SUBSET sigs :
        /\ \A s \in r : s.op = o
        /\ Cardinality({s.dev : s \in r}) = Cardinality(r)
        /\ Cardinality(r) >= Required }

Newer(r, last) == \A s \in r : s.ctr > last[s.dev]

Raise(last, r) ==
    [d \in Devices |-> IF \E s \in r : s.dev = d
                       THEN CHOOSE c \in {s.ctr : s \in {t \in r : t.dev = d}} : TRUE
                       ELSE last[d]]

Init ==
    /\ shown = [d \in Devices |-> None]
    /\ counter = [d \in Devices |-> 0]
    /\ sigs = {}
    /\ hostUsed = {}
    /\ hostLast = [d \in Devices |-> 0]
    /\ log = {}
    /\ gateUsed = {}
    /\ gateLast = [d \in Devices |-> 0]
    /\ deploys = [o \in Ops |-> 0]

(* The host asks device d to approve o: REQUEST3. Any o, any time.         *)
Request(d, o) ==
    /\ shown' = [shown EXCEPT ![d] = o]
    /\ UNCHANGED <<counter, sigs, hostUsed, hostLast, log, gateUsed, gateLast,
                   deploys>>

(* The person reads the screen and chooses the host's code: the secure     *)
(* element stores counter + 1 and signs. Persons approve wanted ones only. *)
Approve(d) ==
    /\ shown[d] \in Wanted
    /\ counter[d] < MaxCounter
    /\ counter' = [counter EXCEPT ![d] = @ + 1]
    /\ sigs' = sigs \cup {[dev |-> d, op |-> shown[d], ctr |-> counter[d] + 1]}
    /\ shown' = [shown EXCEPT ![d] = None]
    /\ UNCHANGED <<hostUsed, hostLast, log, gateUsed, gateLast, deploys>>

(* The person chooses another code, or the approval times out.            *)
Reject(d) ==
    /\ shown[d] # None
    /\ shown' = [shown EXCEPT ![d] = None]
    /\ UNCHANGED <<counter, sigs, hostUsed, hostLast, log, gateUsed, gateLast,
                   deploys>>

(* signer-lab accept --policy: once per operation, counters newer than the *)
(* host's; the receipt goes to the log. Without a gate the target deploys  *)
(* whatever the host accepted.                                             *)
HostAccept(o, r) ==
    /\ r \in Receipts(o)
    /\ o \notin hostUsed
    /\ Newer(r, hostLast)
    /\ hostUsed' = hostUsed \cup {o}
    /\ hostLast' = Raise(hostLast, r)
    /\ log' = log \cup {r}
    /\ IF Gated THEN UNCHANGED deploys
                ELSE deploys' = [deploys EXCEPT ![o] = @ + 1]
    /\ UNCHANGED <<shown, counter, sigs, gateUsed, gateLast>>

(* The attacker restores an old host database (threat T7).                 *)
HostRollback ==
    /\ hostUsed' = {}
    /\ hostLast' = [d \in Devices |-> 0]
    /\ UNCHANGED <<shown, counter, sigs, log, gateUsed, gateLast, deploys>>

(* The attacker appends any receipt it can build to the log.               *)
LogAppend(o, r) ==
    /\ r \in Receipts(o)
    /\ log' = log \cup {r}
    /\ UNCHANGED <<shown, counter, sigs, hostUsed, hostLast, gateUsed, gateLast,
                   deploys>>

(* signer-lab gate check on the target: its own policy, its own record of  *)
(* deployed operations and counters, and the receipt must be in the log.   *)
GateDeploy(o, r) ==
    /\ Gated
    /\ r \in Receipts(o)
    /\ r \in log
    /\ o \notin gateUsed
    /\ Newer(r, gateLast)
    /\ gateUsed' = gateUsed \cup {o}
    /\ gateLast' = Raise(gateLast, r)
    /\ deploys' = [deploys EXCEPT ![o] = @ + 1]
    /\ UNCHANGED <<shown, counter, sigs, hostUsed, hostLast, log>>

Next ==
    \/ \E d \in Devices, o \in Ops : Request(d, o)
    \/ \E d \in Devices : Approve(d) \/ Reject(d)
    \/ \E o \in Ops, r \in SUBSET sigs : HostAccept(o, r) \/ LogAppend(o, r)
                                        \/ GateDeploy(o, r)
    \/ HostRollback

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* What must hold in every reachable state.                                *)

TypeOK ==
    /\ shown \in [Devices -> Ops \cup {None}]
    /\ counter \in [Devices -> 0..MaxCounter]
    /\ sigs \subseteq Sig
    /\ deploys \in [Ops -> Nat]

(* Only what a person approved on the device's screen is ever signed.      *)
OnlyApprovedSigned == \A s \in sigs : s.op \in Wanted

(* A device never uses a counter value twice.                              *)
CountersUnique ==
    \A s, t \in sigs : s.dev = t.dev /\ s.ctr = t.ctr => s = t

(* Nothing is deployed that the persons did not want, and nothing without  *)
(* a quorum of different devices.                                          *)
OnlyWantedDeployed ==
    \A o \in Ops : deploys[o] > 0 =>
        /\ o \in Wanted
        /\ Cardinality({s.dev : s \in {t \in sigs : t.op = o}}) >= Required

(* Every operation is deployed at most once (single use).                  *)
DeployedOnce == \A o \in Ops : deploys[o] <= 1

(* What the gate deployed has a receipt in the transparency log.           *)
DeployedWasLogged ==
    \A o \in gateUsed : \E r \in log : \E s \in r : s.op = o
=============================================================================
