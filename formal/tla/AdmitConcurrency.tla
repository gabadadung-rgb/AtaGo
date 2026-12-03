---- MODULE AdmitConcurrency ----
EXTENDS Naturals, FiniteSets

CONSTANTS Workers, Dev1, Dev2, SaleEv, RevEv, QuarEv, None

Devices == {Dev1, Dev2}
Events == {SaleEv, RevEv, QuarEv}

DeviceOf(e) == IF e = SaleEv THEN Dev2 ELSE Dev1
SeqOrder(e) == IF e = SaleEv THEN 1 ELSE IF e = RevEv THEN 2 ELSE 3
ParentOf(e) == IF e = RevEv THEN SaleEv ELSE None
InitQuarantine(e) == (e = QuarEv)

VARIABLES
    inboxState, claimOwner, claimStale, activeStep,
    ledger, pending, quarantine, rejected, applyCount, deviceHead

vars == <<inboxState, claimOwner, claimStale, activeStep,
          ledger, pending, quarantine, rejected, applyCount, deviceHead>>

TypeOK ==
    /\ inboxState \in [Events -> {"UNCLAIMED", "CLAIMED", "PROCESSED"}]
    /\ claimOwner \in [Events -> Workers \cup {None}]
    /\ claimStale \in [Events -> BOOLEAN]
    /\ activeStep \in [Workers -> Events \cup {None}]
    /\ ledger \subseteq Events
    /\ pending \subseteq Events
    /\ quarantine \subseteq Events
    /\ rejected \subseteq Events
    /\ applyCount \in [Events -> 0..2]
    /\ deviceHead \in [Devices -> 0..3]

Init ==
    /\ inboxState = [e \in Events |-> "UNCLAIMED"]
    /\ claimOwner = [e \in Events |-> None]
    /\ claimStale = [e \in Events |-> FALSE]
    /\ activeStep = [w \in Workers |-> None]
    /\ ledger = {}
    /\ pending = {}
    /\ quarantine = {}
    /\ rejected = {}
    /\ applyCount = [e \in Events |-> 0]
    /\ deviceHead = [d \in Devices |-> 0]

CanClaim(w, e) ==
    /\ activeStep[w] = None
    /\ e \notin (ledger \cup pending \cup quarantine \cup rejected)
    /\ \/ inboxState[e] = "UNCLAIMED"
       \/ (inboxState[e] = "CLAIMED" /\ claimStale[e] /\ claimOwner[e] # w)
    /\ ~\E p \in Events :
        /\ DeviceOf(p) = DeviceOf(e)
        /\ inboxState[p] # "PROCESSED"
        /\ ~claimStale[p]
        /\ SeqOrder(p) < SeqOrder(e)

Claim(w, e) ==
    /\ CanClaim(w, e)
    /\ inboxState' = [inboxState EXCEPT ![e] = "CLAIMED"]
    /\ claimOwner' = [claimOwner EXCEPT ![e] = w]
    /\ claimStale' = [claimStale EXCEPT ![e] = FALSE]
    /\ activeStep' = [activeStep EXCEPT ![w] = e]
    /\ UNCHANGED <<ledger, pending, quarantine, rejected, applyCount, deviceHead>>

BecomeStale(e) ==
    /\ inboxState[e] = "CLAIMED"
    /\ ~claimStale[e]
    /\ claimStale' = [claimStale EXCEPT ![e] = TRUE]
    /\ UNCHANGED <<inboxState, claimOwner, activeStep,
                  ledger, pending, quarantine, rejected, applyCount, deviceHead>>

MarkIfOwner(w, e) ==
    IF inboxState[e] = "CLAIMED" /\ claimOwner[e] = w
    THEN [inboxState EXCEPT ![e] = "PROCESSED"]
    ELSE inboxState

WorkerProcess(w) ==
    /\ activeStep[w] # None
    /\ LET e == activeStep[w]
           d == DeviceOf(e)
       IN
        /\ activeStep' = [activeStep EXCEPT ![w] = None]
        /\ inboxState' = IF e \in (ledger \cup pending \cup quarantine \cup rejected)
                         THEN [inboxState EXCEPT ![e] = "PROCESSED"]
                         ELSE MarkIfOwner(w, e)
        /\ IF e \in (ledger \cup pending \cup quarantine \cup rejected)
           THEN UNCHANGED <<claimOwner, claimStale, ledger, pending,
                            quarantine, rejected, applyCount, deviceHead>>
           ELSE IF InitQuarantine(e)
           THEN /\ quarantine' = quarantine \cup {e}
                /\ deviceHead' = [deviceHead EXCEPT ![d] = @ + 1]
                /\ UNCHANGED <<claimOwner, claimStale, ledger, pending,
                                rejected, applyCount>>
           ELSE IF ParentOf(e) # None /\ ParentOf(e) \notin ledger
           THEN /\ pending' = pending \cup {e}
                /\ deviceHead' = [deviceHead EXCEPT ![d] = @ + 1]
                /\ UNCHANGED <<claimOwner, claimStale, ledger, quarantine,
                                rejected, applyCount>>
           ELSE /\ ledger' = ledger \cup {e}
                /\ applyCount' = [applyCount EXCEPT ![e] = @ + 1]
                /\ deviceHead' = [deviceHead EXCEPT ![d] = @ + 1]
                /\ UNCHANGED <<claimOwner, claimStale, pending, quarantine,
                                rejected>>

ReprocessPending(e) ==
    /\ e \in pending
    /\ (ParentOf(e) = None \/ ParentOf(e) \in ledger)
    /\ pending' = pending \ {e}
    /\ IF e \notin ledger
       THEN /\ ledger' = ledger \cup {e}
            /\ applyCount' = [applyCount EXCEPT ![e] = @ + 1]
       ELSE UNCHANGED <<ledger, applyCount>>
    /\ UNCHANGED <<inboxState, claimOwner, claimStale, activeStep,
                  quarantine, rejected, deviceHead>>

ReleaseQuarantine(e) ==
    /\ e \in quarantine
    /\ InitQuarantine(e)
    /\ (ParentOf(e) = None \/ ParentOf(e) \in ledger)
    /\ quarantine' = quarantine \ {e}
    /\ IF e \notin ledger
       THEN /\ ledger' = ledger \cup {e}
            /\ applyCount' = [applyCount EXCEPT ![e] = @ + 1]
       ELSE UNCHANGED <<ledger, applyCount>>
    /\ UNCHANGED <<inboxState, claimOwner, claimStale, activeStep,
                  pending, rejected, deviceHead>>

AllSettled ==
    /\ \A w \in Workers : activeStep[w] = None
    /\ \A e \in Events : inboxState[e] = "PROCESSED"
    /\ pending = {}
    /\ quarantine = {}

Terminated ==
    /\ AllSettled
    /\ UNCHANGED vars

Progress ==
    \/ (\E w \in Workers, e \in Events : Claim(w, e))
    \/ (\E w \in Workers : WorkerProcess(w))
    \/ (\E e \in Events : ReprocessPending(e) \/ ReleaseQuarantine(e))

Next ==
    \/ Progress
    \/ (\E e \in Events : BecomeStale(e))
    \/ Terminated

Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)

NoDoubleApply == \A e \in Events : applyCount[e] <= 1

DisjointStorage ==
    /\ ledger \cap pending = {}
    /\ ledger \cap quarantine = {}
    /\ pending \cap quarantine = {}

NoLostUpdate ==
    \A e \in Events :
        inboxState[e] = "PROCESSED" =>
            e \in (ledger \cup pending \cup quarantine \cup rejected)

HoldsActiveLease(w) ==
    /\ activeStep[w] # None
    /\ inboxState[activeStep[w]] = "CLAIMED"
    /\ claimOwner[activeStep[w]] = w
    /\ ~claimStale[activeStep[w]]

PerDeviceGuard ==
    \A w1, w2 \in Workers :
        (w1 # w2 /\ HoldsActiveLease(w1) /\ HoldsActiveLease(w2)
         /\ activeStep[w1] # activeStep[w2])
        => (DeviceOf(activeStep[w1]) # DeviceOf(activeStep[w2]))

QuarantineSafety ==
    \A e \in quarantine : InitQuarantine(e)

Convergence == <>(AllSettled)
====
