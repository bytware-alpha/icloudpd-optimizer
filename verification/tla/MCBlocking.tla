---- MODULE MCBlocking ----
EXTENDS DeleteChain
CONSTANTS a1, a2, a3, main, shared
MCAssets == {a1, a2, a3}
MCLanes == {main, shared}
MCLaneOf == [a \in MCAssets |-> IF a = a3 THEN shared ELSE main]
MCBad == {a2}
====
