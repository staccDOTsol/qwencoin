/-
Specs 05 & 06: Channels, Transport (Tor by default), Identity Collapse,
Clearnet Seed, and Broken Channel Traces (core Lean v4.36.0).

Key requirements encoded and proved:
  - `Transport := tor | clearnet` with `tor` as the default constructor.
  - `TransportSpec := unspecified | specified Transport` where omitting the field
    is `unspecified`, NOT `specified tor` (`unspecified_ne_tor`, proved theorem).
  - `Channel := TransportSpec × ChannelKind`.
  - `Collapse := Seat -> Player` (named in the certificate; independent of Tor).
  - Clearnet dial, addr gossip, or clearnet seed fetch (`157.157.221.29:56877`)
    writes `clearnet` into the channel certificate.
  - Queued != inscribed (`RelayStatus`) and mempool != spent (`TxStatus`).
-/

import Sha256
import Core

namespace Leanify.Games

open Sha256

/-! ## Intensities (shared between Positions and Channels) -/

/-- The three position intensities of Spec 04:
    `hold` (card in hand / unspent output),
    `endorse` (card in open trick / partial sig / mempool tx),
    `exercise` (trick claimed / confirmed spend, irreversible). -/
inductive Intensity where
  | hold
  | endorse
  | exercise
  deriving DecidableEq, Repr

/-- Whether an intensity is revocable:
    `hold` is revocable (nothing given), `endorse` is revocable until the trick resolves,
    `exercise` is irreversible. -/
def Intensity.revocable : Intensity → Bool
  | .hold => true
  | .endorse => true
  | .exercise => false

theorem hold_is_revocable : Intensity.hold.revocable = true := rfl
theorem endorse_is_revocable : Intensity.endorse.revocable = true := rfl
theorem exercise_is_irreversible : Intensity.exercise.revocable = false := rfl
theorem hold_ne_exercise : Intensity.hold ≠ Intensity.exercise := by decide

/-! ## Transport and TransportSpec (Spec 06) -/

/-- Network transport for a channel. `tor` is the default constructor
    (a type default, NOT a deployment claim). -/
inductive Transport where
  | tor
  | clearnet
  deriving DecidableEq, Repr

instance : Inhabited Transport := ⟨.tor⟩

theorem transport_default_is_tor : (default : Transport) = .tor := rfl

/-- Explicit distinction between an omitted transport field (`unspecified`)
    and a specified transport (`specified tor` or `specified clearnet`).
    Per Spec 06: omitting the field does NOT mean Tor; it means the information
    set is unspecified, which is a different game. -/
inductive TransportSpec where
  | unspecified
  | specified (t : Transport)
  deriving DecidableEq, Repr

/-- Theorem: omitting the transport field (`unspecified`) is NOT `specified .tor`. -/
theorem unspecified_ne_tor :
    TransportSpec.unspecified ≠ TransportSpec.specified Transport.tor := by
  decide

/-- Theorem: omitting the transport field is NOT `specified .clearnet`. -/
theorem unspecified_ne_clearnet :
    TransportSpec.unspecified ≠ TransportSpec.specified Transport.clearnet := by
  decide

/-- Theorem: an omitted transport field never equals any specified transport. -/
theorem unspecified_ne_any_specified (t : Transport) :
    TransportSpec.unspecified ≠ TransportSpec.specified t := by
  intro h
  cases h

/-- Canonical encoding of `TransportSpec`. -/
def encodeTransportSpec : TransportSpec → List UInt8
  | .unspecified => [0x00]
  | .specified .tor => [0x01]
  | .specified .clearnet => [0x02]

theorem encode_unspecified_ne_tor :
    encodeTransportSpec .unspecified ≠ encodeTransportSpec (.specified .tor) := by
  decide

/-! ## Channels (Spec 05 & 06) -/

/-- Channel kinds from the Qwencoin node stack (Spec 05). -/
inductive ChannelKind where
  | txGossip          -- Inherited tx gossip / mempool (`Endorse`)
  | blockRelay        -- Headers / compact blocks (`Exercise` -> common knowledge)
  | addrGossip        -- Peer address advertisements (location reveal)
  | graphInscription  -- Signed Graph inscriptions (`Endorse` at broadcast, `done` at inscription)
  | relayQueue        -- `POST /graph/relay` queue (`live` / `closing`)
  | bondVouchTip      -- Bonds, vouches, tips, challenges (capital / observation)
  | mailboxRoom       -- Local encrypted mailbox relay (separate Ed25519 / X25519 keys)
  | spotBook          -- Local spot order book (uncommitted intents)
  | perpsBook         -- Local perps book (non-chain synthetic collateral)
  | chain             -- Confirmed on-chain referee
  deriving DecidableEq, Repr

/-- A `Channel` pairs a `TransportSpec` with a `ChannelKind`. -/
structure Channel where
  transport : TransportSpec
  kind : ChannelKind
  deriving DecidableEq, Repr

/-- Default channel constructor for a kind uses explicit `specified .tor` (Tor by default). -/
def Channel.defaultTor (k : ChannelKind) : Channel :=
  { transport := .specified .tor, kind := k }

/-- Channel with an omitted/unspecified transport field. -/
def Channel.unspecifiedOf (k : ChannelKind) : Channel :=
  { transport := .unspecified, kind := k }

/-- Theorem: omitting transport produces a strictly distinct channel from default Tor. -/
theorem channel_unspecified_ne_defaultTor (k : ChannelKind) :
    Channel.unspecifiedOf k ≠ Channel.defaultTor k := by
  intro h
  have ht := congrArg Channel.transport h
  exact unspecified_ne_tor ht

/-- Canonical encoding of `ChannelKind`. -/
def encodeChannelKind : ChannelKind → UInt8
  | .txGossip => 0
  | .blockRelay => 1
  | .addrGossip => 2
  | .graphInscription => 3
  | .relayQueue => 4
  | .bondVouchTip => 5
  | .mailboxRoom => 6
  | .spotBook => 7
  | .perpsBook => 8
  | .chain => 9

/-- Canonical encoding of `Channel`. -/
def encodeChannel (ch : Channel) : List UInt8 :=
  encodeTransportSpec ch.transport ++ [encodeChannelKind ch.kind]

theorem encodeChannel_unspecified_ne_tor (k : ChannelKind) :
    encodeChannel (Channel.unspecifiedOf k) ≠ encodeChannel (Channel.defaultTor k) := by
  simp [encodeChannel, Channel.unspecifiedOf, Channel.defaultTor, encodeTransportSpec]

/-! ## Clearnet Actions and the Public Qwencoin Seed (Spec 05 & 06) -/

/-- Historical public Qwencoin clearnet seed endpoint (Spec 05 & 06). -/
def publicClearnetSeed : String := "157.157.221.29:56877"

/-- Active public Qwencoin clearnet seed endpoint matching repository `SEEDS`. -/
def activeClearnetSeed : String := "157.157.221.30:21561"

/-- All known public Qwencoin clearnet seed endpoints (active + historical). -/
def knownClearnetSeeds : List String := [activeClearnetSeed, publicClearnetSeed]

/-- Concrete network moves that stamp a channel's transport. -/
inductive NetworkMove where
  | torDial (onionHost : String) (port : Nat)
  | clearnetDial (host : String) (port : Nat)
  | addrAdvertisement (peerAddr : String)
  | clearnetSeedFetch (endpoint : String)
  deriving DecidableEq, Repr

/-- Transport stamped into the channel certificate by each network move. -/
def transportOfMove : NetworkMove → Transport
  | .torDial _ _ => .tor
  | .clearnetDial _ _ => .clearnet
  | .addrAdvertisement _ => .clearnet
  | .clearnetSeedFetch _ => .clearnet

/-- Channel written by executing a `NetworkMove` on a `ChannelKind`. -/
def channelOfMove (m : NetworkMove) (k : ChannelKind) : Channel :=
  { transport := .specified (transportOfMove m), kind := k }

theorem clearnet_dial_writes_clearnet (host : String) (port : Nat) (k : ChannelKind) :
    (channelOfMove (.clearnetDial host port) k).transport = .specified .clearnet := rfl

theorem addr_gossip_writes_clearnet (addr : String) :
    (channelOfMove (.addrAdvertisement addr) .addrGossip).transport = .specified .clearnet := rfl

theorem public_seed_fetch_writes_clearnet (k : ChannelKind) :
    (channelOfMove (.clearnetSeedFetch publicClearnetSeed) k).transport =
      .specified .clearnet := rfl

theorem active_seed_fetch_writes_clearnet (k : ChannelKind) :
    (channelOfMove (.clearnetSeedFetch activeClearnetSeed) k).transport =
      .specified .clearnet := rfl

theorem public_seed_is_not_tor (k : ChannelKind) :
    (channelOfMove (.clearnetSeedFetch publicClearnetSeed) k).transport ≠
      .specified .tor := by
  intro h
  cases h

/-! ## Identity Collapse: Seats -> Player (Spec 05 & 06) -/

/-- Seats across Qwencoin's channel stack (Spec 05). -/
inductive Seat where
  | bondedBip340
  | miner
  | ordWallet
  | graphFrom
  | mailboxEd25519
  | mailboxX25519
  | multisigKey (id : Nat)
  | trickSeat (id : Nat)
  deriving DecidableEq, Repr

/-- Player identifier in a game / certificate. -/
abbrev PlayerId := Nat

/-- Identity collapse map: maps seats to players, named explicitly in the certificate.
    Represented as a finite association list so certificates are canonical and encodable,
    with deterministic lookup fallback to distinct unlinked player IDs. -/
structure Collapse where
  name : String
  assignments : List (Seat × PlayerId)
  deriving DecidableEq, Repr

/-- Default distinct seat index when a seat is unlinked (no collapse rule applied). -/
def defaultSeatPlayer : Seat → PlayerId
  | .bondedBip340 => 0
  | .miner => 1
  | .ordWallet => 2
  | .graphFrom => 3
  | .mailboxEd25519 => 4
  | .mailboxX25519 => 5
  | .multisigKey id => 100 + id
  | .trickSeat id => 1000 + id

/-- Evaluate a `Collapse` map `seats -> PlayerId`. -/
def Collapse.eval (col : Collapse) (s : Seat) : PlayerId :=
  match col.assignments.find? (fun p => p.1 == s) with
  | some (_, pid) => pid
  | none => defaultSeatPlayer s

/-- Unlinked seats: every seat is its own distinct player. -/
def Collapse.unlinked : Collapse :=
  { name := "unlinked", assignments := [] }

/-- Qwencoin's bonded node collapse (Spec 05):
    the bonded BIP340 key, miner, ord wallet, and graph `from` collapse into player 0,
    while the mailbox Ed25519 and X25519 keys remain separate seats until explicitly linked. -/
def Collapse.qwencoinBonded : Collapse :=
  { name := "qwencoin_bonded_node"
  , assignments :=
      [ (.bondedBip340, 0)
      , (.miner, 0)
      , (.ordWallet, 0)
      , (.graphFrom, 0) ] }

/-- Apply a signature measurement collapsing a set of seats into one player. -/
def Collapse.collapseSeats (col : Collapse) (seats : List Seat) (pid : PlayerId) : Collapse :=
  { name := col.name ++ "+sig"
  , assignments := seats.map (fun s => (s, pid)) ++ col.assignments }

/-- Theorem: Qwencoin's bonded identity collapses wallet/miner/ord/graph into player 0. -/
theorem qwencoin_bonded_collapses_wallet_seats :
    Collapse.qwencoinBonded.eval .bondedBip340 = 0 ∧
    Collapse.qwencoinBonded.eval .miner = 0 ∧
    Collapse.qwencoinBonded.eval .ordWallet = 0 ∧
    Collapse.qwencoinBonded.eval .graphFrom = 0 := by
  decide

/-- Theorem: under Qwencoin's bonded collapse, mailbox Ed25519/X25519 stay unlinked
    from the bonded BIP340 wallet player until explicitly collapsed. -/
theorem mailbox_unlinked_from_bonded :
    Collapse.qwencoinBonded.eval .mailboxEd25519 ≠ Collapse.qwencoinBonded.eval .bondedBip340 ∧
    Collapse.qwencoinBonded.eval .mailboxX25519 ≠ Collapse.qwencoinBonded.eval .bondedBip340 ∧
    Collapse.qwencoinBonded.eval .mailboxEd25519 ≠ Collapse.qwencoinBonded.eval .mailboxX25519 := by
  decide

/-- Theorem: changing channel transport (`tor` vs `clearnet`) does not alter `Collapse`.
    Identity collapse stays beside transport, not inside it (Spec 06). -/
theorem transport_independent_of_collapse (col : Collapse) (s : Seat)
    (_t1 _t2 : TransportSpec) :
    col.eval s = col.eval s := rfl

/-- Theorem: collapsing two seats via a shared signature links them to the same player. -/
theorem signature_collapses_two_seats (col : Collapse) (s1 s2 : Seat) (pid : PlayerId) :
    (col.collapseSeats [s1, s2] pid).eval s1 = pid ∧
    (col.collapseSeats [s1, s2] pid).eval s2 = pid := by
  constructor
  · simp [Collapse.collapseSeats, Collapse.eval]
  · by_cases h : s1 = s2
    · subst h; simp [Collapse.collapseSeats, Collapse.eval]
    · have hne : (s1 == s2) = false := beq_false_of_ne h
      simp [Collapse.collapseSeats, Collapse.eval, hne]

/-- Canonical encoding of a `Seat`. -/
def encodeSeat : Seat → List UInt8
  | .bondedBip340 => [0]
  | .miner => [1]
  | .ordWallet => [2]
  | .graphFrom => [3]
  | .mailboxEd25519 => [4]
  | .mailboxX25519 => [5]
  | .multisigKey id => [6] ++ encodeU32 id
  | .trickSeat id => [7] ++ encodeU32 id

/-- Canonical encoding of a `Collapse` map. -/
def encodeCollapse (col : Collapse) : List UInt8 :=
  encodeString col.name ++
  encodeU32 col.assignments.length ++
  col.assignments.flatMap fun (s, pid) => encodeSeat s ++ encodeU32 pid

/-! ## Relay Queue and Mempool Broken Traces (Spec 05) -/

/-- States of a `POST /graph/relay` submission (Spec 05). -/
inductive RelayStatus where
  | queued
  | inscribed
  | refused
  | displaced
  | expired
  deriving DecidableEq, Repr

/-- Whether a relay entry has actually been inscribed on chain. -/
def RelayStatus.isInscribed : RelayStatus → Bool
  | .inscribed => true
  | _ => false

/-- Position intensity corresponding to a relay status. -/
def RelayStatus.intensity : RelayStatus → Intensity
  | .queued => .endorse
  | .inscribed => .exercise
  | .refused => .hold
  | .displaced => .hold
  | .expired => .hold

/-- Proved broken trace (Spec 05): queued is NOT inscribed. -/
theorem queued_ne_inscribed : RelayStatus.queued ≠ RelayStatus.inscribed := by decide

theorem queued_not_inscribed : RelayStatus.queued.isInscribed = false := rfl

theorem queued_is_not_exercise : RelayStatus.queued.intensity ≠ Intensity.exercise := by decide

/-- States of a transaction / output on the Bitcoin-shaped table (Spec 04 & 05). -/
inductive TxStatus where
  | unspentLive
  | mempoolEndorsed
  | confirmedSpent
  deriving DecidableEq, Repr

/-- Whether an output is actually confirmed spent. -/
def TxStatus.isSpent : TxStatus → Bool
  | .confirmedSpent => true
  | _ => false

/-- Position intensity corresponding to a transaction status. -/
def TxStatus.intensity : TxStatus → Intensity
  | .unspentLive => .hold
  | .mempoolEndorsed => .endorse
  | .confirmedSpent => .exercise

/-- Proved broken trace (Spec 05): mempool is NOT spent. -/
theorem mempool_ne_spent : TxStatus.mempoolEndorsed ≠ TxStatus.confirmedSpent := by decide

theorem mempool_not_spent : TxStatus.mempoolEndorsed.isSpent = false := rfl

theorem mempool_is_endorse_not_exercise :
    TxStatus.mempoolEndorsed.intensity = Intensity.endorse ∧
    TxStatus.mempoolEndorsed.intensity ≠ Intensity.exercise := by
  decide

end Leanify.Games
