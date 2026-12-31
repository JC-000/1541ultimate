/* table_env.h: what engine_table.c asks of the build under test, one file per implementation of tls_engine.h. */
#ifndef TABLE_ENV_H
#define TABLE_ENV_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void env_init(void);                     // once, before the first engine call
void env_set_clock(uint32_t unix_time);  // what the one clock answers; 0: not set
// 0: the entropy source is dead, and the next random draw finds that out. 1: alive again
void env_entropy(int alive);
// What this implementation puts in its first ClientHello, in order
typedef struct {
    const uint16_t *suites; // without the renegotiation SCSV
    int n_suites;
    const uint16_t *groups;
    int n_groups;
    const uint16_t *shares; // the key shares, and their lengths
    const int *share_len;
    int n_shares;
} env_hello_t;
const env_hello_t *env_hello(int only13);
// The group a server with its default groups ends up with, in this version
uint16_t env_group(int version);
// Whether an intermediate that has the public key of the trusted CA is taken for a certificate of its own
int env_takes_same_key_intermediate(void);
// Whether name constraints on e-mail addresses, URIs and the other forms beside DNS names and addresses are evaluated
int env_has_all_name_forms(void);
// Whether a TLS 1.3 server with a secp521r1 key is answered by an alert (the signature algorithm is not offered), and
// not by a refusal of its certificate
int env_alerts_p521_server(void);
// Seeds that the entropy callback has given or refused to give a generator, since the start
uint32_t env_seeds(void);
// The entropy source dies once it has given one more seed. env_entropy(1) brings it back
void env_entropy_dies_after_next_seed(void);
// Seeds that the engine by itself asks for after OPEN in one handshake (with Mbed TLS the one reseed of a handshake is
// the start-up's, tls_startup.h, which the table does not run)
int env_seeds_after_open(void);
// Whether trust mode BUNDLE verifies against anything in this build
int env_has_bundle(void);
// The roots BUNDLE verifies against from now on (DER, copied), in place of the shipped table. No session may be open.
// Called only when env_has_bundle()
void env_set_roots(const uint8_t *const der[], const int len[], int count);
// Whether a ClientHello that also offers TLS 1.3 can offer ecdsa+SHA-512 (0x0603) without secp521r1
int env_offers_ecdsa_sha512(void);
// Whether the ClientHello offers a hybrid post-quantum group (and then maybe a share of it)
int env_has_hybrid(void);
// The ClientHello's signature_algorithms in order, to be pinned; returns their number, or 0 to pin nothing
int env_sigalgs(const uint16_t **list);

// Whether a trailing dot in the name asked, or in the certificate, is left out of the comparison
int env_takes_trailing_dot(void);
// Whether names are matched that are no host name by the strict rule: a label ending in '-', a last label of digits, an
// IP address literal against an iPAddress entry
int env_takes_odd_names(void);

// Whether, of several certificates of one intermediate that a server sends, one that can stand on the path is picked
// wherever it comes in the list (Mbed TLS takes the first of the name)
int env_picks_usable_issuer(void);

// Whether a certificate list of more than 6 certificates or 12,288 bytes is refused (93, 0x100)
int env_caps_chain(void);
// Counts the signature verifications from now on; env_verifications() gives the number, -1 where this build cannot tell
void env_count_verifications(void);
int env_verifications(void);
// Counts from now on how often a certificate is read (parsed) by the client; env_parses() gives the number
void env_count_parses(void);
int env_parses(void);

// Whether a server certificate that says CA:TRUE and has no alternative names, and is not the trusted CA itself, is taken.
// The wolfSSL engine refuses it: the library does not hold its common name against name constraints
int env_takes_ca_server_without_san(void);

// Whether a certificate with an iPAddress entry whose constructed bit is set is taken, the entry standing for nothing
int env_passes_over_constructed_address(void);

// Whether a CA with a name constraints extension that holds no list is taken
int env_takes_empty_name_constraints(void);

// Whether a certificate of a CA's own name is left out of the CAs counted against that CA's path length
int env_passes_renewed_below_limit(void);

// The nth allocation from now on fails (the engine's and the library's, not the server's); 0: none. Returns whether one
// has failed since the last call, or -1 where this build cannot do that
int env_fail_allocation(int n);
// Gives this certificate, cut short at every length and altered in every byte, to the parts that read certificate bytes
// themselves. 0: they stayed inside it
int env_fuzz_certificate(const uint8_t *der, int len);

// Whether a '_' in a name is matched
int env_takes_underscore(void);
// Whether a wildcard covers names when the name asked has a label in punycode ("xn--")
int env_takes_idn_wildcard(void);

// 1: the field engine fails from now on; 0: it is well again. Returns 0 where this build cannot do that
int env_engine_fault(int on);

// Whether, of two issuers of one name, the one the key identifier points to is the one whose dates are reported
int env_reports_signing_issuer(void);

#ifdef __cplusplus
}
#endif

#endif
