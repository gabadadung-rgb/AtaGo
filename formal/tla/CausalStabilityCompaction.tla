---- MODULE CausalStabilityCompaction ----
EXTENDS Naturals, FiniteSets

CONSTANTS Events, TtlTicks, MaxTime, InitOfflineWin

MaxSeq == Cardinality(Events)

VARIABLES
    now, offlineWin, status, occurredAt, serverSeq,
    nextSeq, cpFrontier, cpLastSeq, cpFolded

vars == <<now, offlineWin, status, occurredAt, serverSeq,
          nextSeq, cpFrontier, cpLastSeq, cpFolded>>

EffectiveWindow(w) == IF w > TtlTicks THEN w ELSE TtlTicks

Min2(a, b) == IF a < b THEN a ELSE b

MinOccurred(S) ==
    IF S = {} THEN MaxTime
    ELSE CHOOSE t \in 0..MaxTime :
        (\E e \in S : occurredAt[e] = t) /\ (\A e \in S : occurredAt[e] >= t)

PendingSet == {e \in Events : status[e] = "PENDING"}
QuarRelSet == {e \in Events : status[e] = "QUAR_REL"}
LedgerSet == {e \in Events : status[e] = "LEDGER"}
TailSet == {e \in LedgerSet : serverSeq[e] > cpLastSeq}

BaseBound ==
    IF now >= EffectiveWindow(offlineWin)
    THEN now - EffectiveWindow(offlineWin)
    ELSE 0

RawCandidateFrontier ==
    Min2(BaseBound, Min2(MinOccurred(PendingSet), MinOccurred(QuarRelSet)))

TypeOK ==
    /\ now \in 0..MaxTime
    /\ offlineWin \in {InitOfflineWin, InitOfflineWin + 2}
    /\ status \in [Events -> {"UNSEEN", "PENDING", "QUAR_REL", "QUAR_EXP", "STALE_TERM", "LEDGER"}]
    /\ occurredAt \in [Events -> 0..MaxTime]
    /\ serverSeq \in [Events -> 0..MaxSeq]
    /\ nextSeq \in 1..(MaxSeq + 1)
    /\ cpFrontier \in 0..MaxTime
    /\ cpLastSeq \in 0..MaxSeq
    /\ cpFolded \subseteq Events

Init ==
    /\ now = 0
    /\ offlineWin = InitOfflineWin
    /\ status = [e \in Events |-> "UNSEEN"]
    /\ occurredAt = [e \in Events |-> 0]
    /\ serverSeq = [e \in Events |-> 0]
    /\ nextSeq = 1
    /\ cpFrontier = 0
    /\ cpLastSeq = 0
    /\ cpFolded = {}

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<offlineWin, status, occurredAt, serverSeq,
                  nextSeq, cpFrontier, cpLastSeq, cpFolded>>

RaiseOfflineWindow ==
    /\ offlineWin = InitOfflineWin
    /\ offlineWin' = InitOfflineWin + 2
    /\ UNCHANGED <<now, status, occurredAt, serverSeq,
                  nextSeq, cpFrontier, cpLastSeq, cpFolded>>

AdmitDirect(e, ts) ==
    /\ status[e] = "UNSEEN"
    /\ ts \in 0..now
    /\ nextSeq <= MaxSeq
    /\ status' = [status EXCEPT ![e] = "LEDGER"]
    /\ occurredAt' = [occurredAt EXCEPT ![e] = ts]
    /\ serverSeq' = [serverSeq EXCEPT ![e] = nextSeq]
    /\ nextSeq' = nextSeq + 1
    /\ UNCHANGED <<now, offlineWin, cpFrontier, cpLastSeq, cpFolded>>

ParkPending(e, ts) ==
    /\ status[e] = "UNSEEN"
    /\ ts \in 0..now
    /\ now < ts + TtlTicks
    /\ status' = [status EXCEPT ![e] = "PENDING"]
    /\ occurredAt' = [occurredAt EXCEPT ![e] = ts]
    /\ UNCHANGED <<now, offlineWin, serverSeq, nextSeq, cpFrontier, cpLastSeq, cpFolded>>

ParkQuarantine(e, ts) ==
    /\ status[e] = "UNSEEN"
    /\ ts \in 0..now
    /\ now < ts + TtlTicks
    /\ status' = [status EXCEPT ![e] = "QUAR_REL"]
    /\ occurredAt' = [occurredAt EXCEPT ![e] = ts]
    /\ UNCHANGED <<now, offlineWin, serverSeq, nextSeq, cpFrontier, cpLastSeq, cpFolded>>

ParkExpiredQuarantine(e, ts) ==
    /\ status[e] = "UNSEEN"
    /\ ts \in 0..now
    /\ now >= ts + TtlTicks
    /\ status' = [status EXCEPT ![e] = "QUAR_EXP"]
    /\ occurredAt' = [occurredAt EXCEPT ![e] = ts]
    /\ UNCHANGED <<now, offlineWin, serverSeq, nextSeq, cpFrontier, cpLastSeq, cpFolded>>

ResolveToLedger(e) ==
    /\ status[e] \in {"PENDING", "QUAR_REL"}
    /\ nextSeq <= MaxSeq
    /\ status' = [status EXCEPT ![e] = "LEDGER"]
    /\ serverSeq' = [serverSeq EXCEPT ![e] = nextSeq]
    /\ nextSeq' = nextSeq + 1
    /\ UNCHANGED <<now, offlineWin, occurredAt, cpFrontier, cpLastSeq, cpFolded>>

ExpireQuarantine(e) ==
    /\ status[e] = "QUAR_REL"
    /\ now >= occurredAt[e] + TtlTicks
    /\ status' = [status EXCEPT ![e] = "QUAR_EXP"]
    /\ UNCHANGED <<now, offlineWin, occurredAt, serverSeq,
                  nextSeq, cpFrontier, cpLastSeq, cpFolded>>

ExpirePending(e) ==
    /\ status[e] = "PENDING"
    /\ now >= occurredAt[e] + TtlTicks
    /\ status' = [status EXCEPT ![e] = "STALE_TERM"]
    /\ UNCHANGED <<now, offlineWin, occurredAt, serverSeq,
                  nextSeq, cpFrontier, cpLastSeq, cpFolded>>

SealCheckpoint ==
    LET cand == RawCandidateFrontier
        targetSeq == nextSeq - 1
    IN
        /\ cand >= cpFrontier
        /\ (cand > cpFrontier \/ targetSeq > cpLastSeq)
        /\ cpFrontier' = cand
        /\ cpLastSeq' = targetSeq
        /\ cpFolded' = {e \in Events : status[e] = "LEDGER" /\ serverSeq[e] <= targetSeq}
        /\ UNCHANGED <<now, offlineWin, status, occurredAt, serverSeq, nextSeq>>

Terminated ==
    /\ now = MaxTime
    /\ \A e \in Events : status[e] \in {"LEDGER", "QUAR_EXP", "STALE_TERM"}
    /\ UNCHANGED vars

Next ==
    \/ Tick
    \/ RaiseOfflineWindow
    \/ (\E e \in Events, ts \in 0..MaxTime :
            AdmitDirect(e, ts) \/ ParkPending(e, ts) \/ ParkQuarantine(e, ts) \/ ParkExpiredQuarantine(e, ts))
    \/ (\E e \in Events :
            ResolveToLedger(e) \/ ExpireQuarantine(e) \/ ExpirePending(e))
    \/ SealCheckpoint
    \/ Terminated

Spec == Init /\ [][Next]_vars

DualCoordinateConsistency ==
    /\ \A e \in (PendingSet \cup QuarRelSet) : occurredAt[e] >= cpFrontier
    /\ \A e \in cpFolded : status[e] = "LEDGER" /\ serverSeq[e] <= cpLastSeq

CheckpointTailEquivalence ==
    /\ (cpFolded \cup TailSet = LedgerSet)
    /\ (cpFolded \cap TailSet = {})

FrontierMonotonic == [][cpFrontier' >= cpFrontier]_vars
NoRawLedgerDelete == [][LedgerSet \subseteq LedgerSet']_vars
QuarantineExpiredTerminal ==
    [][\A e \in Events : status[e] = "QUAR_EXP" => status'[e] = "QUAR_EXP"]_vars
====
