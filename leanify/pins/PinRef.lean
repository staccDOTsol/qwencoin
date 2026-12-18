/-
The pin reference. The resident kernel computes Nat arithmetic on literals and expands string
literals itself, standing in for these constants; it does so only for a file whose declarations
of them are, digest for digest, the ones this file exports on the pinned toolchain
(Lean 4.36.0, githash 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9).
-/
def pinRef :=
  (@Nat.add, @Nat.sub, @Nat.mul, @Nat.div, @Nat.mod, @Nat.gcd, @Nat.beq, @Nat.ble,
   @Nat.land, @Nat.lor, @Nat.xor, @Nat.shiftLeft, @Nat.shiftRight, @Nat.pow,
   @Bool.true, @Bool.false, @String.ofList, @Char.ofNat, @List.nil, @List.cons, @Nat.zero, @Nat.succ)

theorem pinLit : (2 : Nat) + 2 = 4 ∧ "ab".length = 2 := ⟨rfl, rfl⟩
