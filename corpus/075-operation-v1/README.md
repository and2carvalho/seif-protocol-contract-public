# 075 · SEIF Operation v1

Candidate vectors for the generic request → decision → effect → receipt
correlation envelope. Vectors check shared IDs, pending and denied lifecycle
rules, effect state, consumer confirmation, and the rule that a denied
operation has no effect. Domain request/authority/receipt details remain owned
by their specific contract, including #95 and the CLI kit.

All identities, reasons and digests are synthetic. A `CONSUMER_CONFIRMED`
state in a fixture is not a cryptographic signature or provenance claim.
