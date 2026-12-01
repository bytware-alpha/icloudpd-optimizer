---- MODULE MCLarge ----
EXTENDS DeleteChain
CONSTANTS a1, a2, a3, a4, main, shared
MCAssets == {a1, a2, a3, a4}
MCLanes == {main, shared}
MCLaneOf == [a \in MCAssets |-> IF a \in {a3, a4} THEN shared ELSE main]
MCBad == {a2}
====
