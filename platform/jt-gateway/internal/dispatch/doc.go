// Package dispatch sends platform commands to devices and correlates their
// replies.
//
// # The correlation model
//
// JT/T 808 has no request identifier. A platform message carries a header
// serial number, and a device answers by echoing that serial back in a reply
// message — usually the terminal general response 0x0001, but for several
// commands a purpose-built reply with its own identifier. Correlation is
// therefore the pair (outbound serial number, inbound message identifier), and
// the second half of that pair is vendor data, not protocol knowledge: the set
// of identifiers that may answer a given outbound message comes from the
// device profile via [profile.Compiled.RepliesFor]. Nothing here hardcodes a
// reply pair, because vendors add and rename them and a hardcoded table would
// silently stop correlating on the next firmware release.
//
// A profile that declares no replies for a message is stating that the device
// does not answer it. Such a command is sent and reported as dispatched with an
// unspecified result rather than waited on, so that "the vendor never answers
// this" does not present to an operator as a timeout.
//
// # The idempotency rule
//
// This is the single most consequential rule in the package.
//
// A dispatch timeout means the reply was lost. It does not mean the command was
// lost. The device may well have received the message, rebooted, formatted its
// card, started a firmware upgrade or re-pointed itself at a new server, and
// then failed to get its acknowledgement back through a cellular link that
// dropped a packet or a NAT binding.
//
// Retrying on that signal is how a fleet gets bricked: a second reboot lands
// mid-boot, a second server-endpoint change races the first, a second firmware
// upgrade interrupts the one already flashing. So only commands for which
// [canonical.CommandKind.Idempotent] reports true are retried. Everything else
// is dispatched exactly once, and a timeout on it yields
// [canonical.CommandResultTimeout] together with [ErrNotRetryable]: the outcome
// is genuinely unknown and must be resolved by observing the device — its next
// registration, its next heartbeat, its reported parameters — never by
// resending.
//
// # Two-phase confirmation
//
// Commands for which [canonical.CommandKind.Destructive] reports true are
// refused unless the caller presents an unexpired [canonical.Confirmation]
// token that this dispatcher issued for that exact device and command kind.
// Tokens are single-use and short-lived, which stops a mis-click, a replayed
// API call or a retry loop upstream from formatting a card or repointing a
// fleet. See [Dispatcher.IssueConfirmation].
//
// # Bounds
//
// Every map in the dispatcher is capped and every entry expires. The pending
// table is reachable by any operator and, through replies, by any misbehaving
// device; an unbounded correlation map would be a memory leak with an external
// trigger. Sends beyond [Config.MaxPending] are refused with [ErrPendingFull]
// rather than queued.
//
// # Time
//
// Nothing here reads the wall clock. Timeouts, retry backoff and token expiry
// all go through the injected [clock.Clock], which is what makes the retry
// schedule an exact assertion in tests rather than a sleep.
package dispatch
