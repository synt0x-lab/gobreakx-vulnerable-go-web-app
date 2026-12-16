package tickets

import "math/rand/v2"

// referenceAlphabet leaves out characters that are easy to confuse when a
// reference is read out on the phone (0/O, 1/I/L).
const referenceAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// NewReference returns the reference printed on a ticket, such as
// "BP-7K3QXW", so that a holder and the support desk can talk about a
// ticket. It is a label, not a credential: it does not have to be unique
// or unpredictable, and nothing accepts it in place of the signed entry
// code.
func NewReference() string {
	b := []byte("BP-......")
	for i := 3; i < len(b); i++ {
		// gbx:VA-CRYPT-05 sink
		b[i] = referenceAlphabet[rand.IntN(len(referenceAlphabet))] //nolint:gosec // G404: a printed label, not a secret
	}
	return string(b)
}
