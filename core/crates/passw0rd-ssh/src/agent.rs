//! The ssh-agent protocol (draft-miller-ssh-agent): each message is a 32-bit big-endian length
//! and a body that starts with a type byte. Passw0rd's agent lists keys and signs; adding or
//! removing keys through the agent is refused (keys live in vaults).
//!
//! OpenSSH clients (8.9 and later) also tell the agent which server they are signing in to, with
//! the `session-bind@openssh.com` extension: the server's host key, the SSH session id and the
//! server's signature over that id. A [`Connection`] checks the signature and, once bound, signs
//! only user-authentication requests for that same session, as OpenSSH's own agent does. That
//! way the approval can name the server, and the signature can't be used for another one.

use aws_lc_rs::signature::{self as sig, UnparsedPublicKey};

use crate::put_string;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;

/// Larger messages are refused (OpenSSH's limit is 256 KiB).
pub const MAX_MESSAGE: usize = 256 * 1024;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
/// OpenSSH's agent keeps at most this many bindings per connection.
const MAX_BINDINGS: usize = 16;
const USERAUTH_REQUEST: u8 = 50;

/// Where a signature goes, when the client bound its session to a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// The server's host key blob; the server proved it holds the key.
    pub host_key: Vec<u8>,
    /// The user name the client signs in as.
    pub user: String,
    /// The host key of the server the agent was forwarded to, when the request comes from there.
    pub forwarded_through: Option<Vec<u8>>,
}

/// Where the agent's keys come from, and who approves signatures.
pub trait Keys {
    /// (public key blob, comment) of every offered key.
    fn identities(&self) -> Vec<(Vec<u8>, String)>;
    /// The signature blob, or `None` (unknown key, refused by the user, or failed).
    /// `destination` is known when the client bound its session to a server.
    fn sign(
        &self,
        blob: &[u8],
        data: &[u8],
        flags: u32,
        destination: Option<&Destination>,
    ) -> Option<Vec<u8>>;
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_at_checked(4)?;
        self.0 = rest;
        Some(u32::from_be_bytes(head.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
}

/// A session the client bound to a server (`session-bind@openssh.com`).
struct Binding {
    host_key: Vec<u8>,
    session_id: Vec<u8>,
    /// The client forwarded the agent to that server (requests may come from there).
    forwarding: bool,
}

/// One client connection; it remembers the sessions the client bound.
#[derive(Default)]
pub struct Connection {
    bindings: Vec<Binding>,
}

impl Connection {
    /// Answers one message body (type byte and payload); returns the reply body.
    pub fn handle(&mut self, body: &[u8], keys: &dyn Keys) -> Vec<u8> {
        let Some((&kind, payload)) = body.split_first() else {
            return vec![FAILURE];
        };
        match kind {
            REQUEST_IDENTITIES => {
                let ids = keys.identities();
                let mut out = vec![IDENTITIES_ANSWER];
                out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
                for (blob, comment) in ids {
                    put_string(&mut out, &blob);
                    put_string(&mut out, comment.as_bytes());
                }
                out
            }
            SIGN_REQUEST => {
                let mut r = Reader(payload);
                let (Some(blob), Some(data)) = (r.string(), r.string()) else {
                    return vec![FAILURE];
                };
                let flags = r.u32().unwrap_or(0);
                let Ok(destination) = self.destination(data) else {
                    return vec![FAILURE];
                };
                match keys.sign(blob, data, flags, destination.as_ref()) {
                    Some(signature) => {
                        let mut out = vec![SIGN_RESPONSE];
                        put_string(&mut out, &signature);
                        out
                    }
                    None => vec![FAILURE],
                }
            }
            EXTENSION => {
                let mut r = Reader(payload);
                if r.string() == Some(SESSION_BIND) && self.bind(r) {
                    vec![SUCCESS]
                } else {
                    // Other extensions are optional; FAILURE says "unsupported".
                    vec![FAILURE]
                }
            }
            _ => vec![FAILURE],
        }
    }

    /// `string hostkey, string session id, string signature, bool forwarding`.
    fn bind(&mut self, mut r: Reader<'_>) -> bool {
        let (Some(host_key), Some(session_id), Some(signature), Some(forwarding)) =
            (r.string(), r.string(), r.string(), r.byte())
        else {
            return false;
        };
        // After a binding for signing in (not forwarding), the connection is used up.
        if self.bindings.len() >= MAX_BINDINGS
            || self.bindings.last().is_some_and(|b| !b.forwarding)
        {
            return false;
        }
        if !verify(host_key, session_id, signature) {
            return false;
        }
        self.bindings.push(Binding {
            host_key: host_key.to_vec(),
            session_id: session_id.to_vec(),
            forwarding: forwarding != 0,
        });
        true
    }

    /// `Ok(None)` if the client never bound a session. Once bound, only a user-authentication
    /// request for the last bound session may be signed, and not through a binding that was only
    /// for forwarding; anything else is `Err` (refused).
    fn destination(&self, data: &[u8]) -> Result<Option<Destination>, ()> {
        let Some(last) = self.bindings.last() else {
            return Ok(None);
        };
        if last.forwarding {
            return Err(());
        }
        let mut r = Reader(data);
        if r.string() != Some(last.session_id.as_slice()) || r.byte() != Some(USERAUTH_REQUEST) {
            return Err(());
        }
        let user = r.string().ok_or(())?;
        Ok(Some(Destination {
            host_key: last.host_key.clone(),
            user: String::from_utf8_lossy(user).into_owned(),
            forwarded_through: self
                .bindings
                .iter()
                .find(|b| b.forwarding)
                .map(|b| b.host_key.clone()),
        }))
    }
}

/// Answers one message on a connection of its own (no session bindings carry over).
pub fn handle(body: &[u8], keys: &dyn Keys) -> Vec<u8> {
    Connection::default().handle(body, keys)
}

fn strip_zeros(m: &[u8]) -> &[u8] {
    &m[m.iter().position(|&b| b != 0).unwrap_or(m.len())..]
}

/// `m` (an SSH mpint, maybe with a sign byte) as exactly `size` big-endian bytes.
fn fixed(m: &[u8], size: usize) -> Option<Vec<u8>> {
    let m = strip_zeros(m);
    (m.len() <= size).then(|| [vec![0; size - m.len()], m.to_vec()].concat())
}

/// Checks an SSH signature blob (`string algorithm, string signature`) by the key `public_blob`
/// over `data`: Ed25519, ECDSA P-256 / P-384 / P-521, RSA with SHA-256 / SHA-512.
#[must_use]
pub fn verify(public_blob: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let mut k = Reader(public_blob);
    let mut s = Reader(signature);
    let (Some(kind), Some(algorithm), Some(sig_bytes)) = (k.string(), s.string(), s.string())
    else {
        return false;
    };
    match kind {
        b"ssh-ed25519" => {
            algorithm == kind
                && k.string().is_some_and(|pk| {
                    UnparsedPublicKey::new(&sig::ED25519, pk)
                        .verify(data, sig_bytes)
                        .is_ok()
                })
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let (scheme, size): (&'static sig::EcdsaVerificationAlgorithm, usize) = match kind {
                b"ecdsa-sha2-nistp256" => (&sig::ECDSA_P256_SHA256_FIXED, 32),
                b"ecdsa-sha2-nistp384" => (&sig::ECDSA_P384_SHA384_FIXED, 48),
                _ => (&sig::ECDSA_P521_SHA512_FIXED, 66),
            };
            let (Some(_curve), Some(point)) = (k.string(), k.string()) else {
                return false;
            };
            let mut inner = Reader(sig_bytes);
            let (Some(r), Some(s)) = (
                inner.string().and_then(|r| fixed(r, size)),
                inner.string().and_then(|s| fixed(s, size)),
            ) else {
                return false;
            };
            algorithm == kind
                && UnparsedPublicKey::new(scheme, point)
                    .verify(data, &[r, s].concat())
                    .is_ok()
        }
        b"ssh-rsa" => {
            let scheme: &'static sig::RsaParameters = match algorithm {
                b"rsa-sha2-256" => &sig::RSA_PKCS1_2048_8192_SHA256,
                b"rsa-sha2-512" => &sig::RSA_PKCS1_2048_8192_SHA512,
                // SHA-1 `ssh-rsa` signatures are refused, as for signing.
                _ => return false,
            };
            let (Some(e), Some(n)) = (k.string(), k.string()) else {
                return false;
            };
            sig::RsaPublicKeyComponents {
                n: strip_zeros(n),
                e: strip_zeros(e),
            }
            .verify(scheme, data, sig_bytes)
            .is_ok()
        }
        _ => false,
    }
}

/// A length-prefixed message.
#[must_use]
pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aws_lc_rs::signature as sig;

    use super::*;
    use crate::Key;

    struct One(Key);

    impl Keys for One {
        fn identities(&self) -> Vec<(Vec<u8>, String)> {
            vec![(self.0.public_blob.clone(), self.0.comment.clone())]
        }
        fn sign(
            &self,
            blob: &[u8],
            data: &[u8],
            flags: u32,
            _destination: Option<&Destination>,
        ) -> Option<Vec<u8>> {
            (blob == self.0.public_blob)
                .then(|| self.0.sign(data, flags).ok())
                .flatten()
        }
    }

    /// Records the destination it was asked to sign for.
    struct Recorder(Key, std::cell::RefCell<Vec<Option<Destination>>>);

    impl Keys for Recorder {
        fn identities(&self) -> Vec<(Vec<u8>, String)> {
            Vec::new()
        }
        fn sign(
            &self,
            _blob: &[u8],
            data: &[u8],
            flags: u32,
            destination: Option<&Destination>,
        ) -> Option<Vec<u8>> {
            self.1.borrow_mut().push(destination.cloned());
            self.0.sign(data, flags).ok()
        }
    }

    fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut req = vec![SIGN_REQUEST];
        put_string(&mut req, blob);
        put_string(&mut req, data);
        req.extend_from_slice(&flags.to_be_bytes());
        req
    }

    fn session_bind(host: &Key, session_id: &[u8], forwarding: bool) -> Vec<u8> {
        let mut req = vec![EXTENSION];
        put_string(&mut req, SESSION_BIND);
        put_string(&mut req, &host.public_blob);
        put_string(&mut req, session_id);
        put_string(
            &mut req,
            &host.sign(session_id, crate::FLAG_RSA_SHA2_256).unwrap(),
        );
        req.push(u8::from(forwarding));
        req
    }

    /// What ssh signs to sign in: session id, SSH_MSG_USERAUTH_REQUEST, user, service, ...
    fn userauth(session_id: &[u8], user: &str) -> Vec<u8> {
        let mut data = Vec::new();
        put_string(&mut data, session_id);
        data.push(USERAUTH_REQUEST);
        put_string(&mut data, user.as_bytes());
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, b"publickey");
        data.push(1);
        data
    }

    #[test]
    fn lists_and_signs_with_an_ecdsa_key_from_ssh_keygen() {
        let key = crate::load(include_str!("../tests/ec_test_key"), "ec").unwrap();
        // The public key matches the one ssh-keygen wrote.
        let pub_line = include_str!("../tests/ec_test_key.pub");
        assert!(
            pub_line.starts_with(
                key.public_openssh
                    .split(' ')
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
                    .as_str()
            )
        );
        let keys = One(key);

        let reply = handle(&[REQUEST_IDENTITIES], &keys);
        assert_eq!(reply[0], IDENTITIES_ANSWER);
        assert_eq!(&reply[1..5], &1u32.to_be_bytes());

        let blob = keys.0.public_blob.clone();
        let reply = handle(&sign_request(&blob, b"session data", 0), &keys);
        assert_eq!(reply[0], SIGN_RESPONSE);
        // Unknown keys and garbage get FAILURE.
        assert_eq!(
            handle(&sign_request(b"other", b"x", 0), &keys),
            vec![FAILURE]
        );
        assert_eq!(handle(&[SIGN_REQUEST, 0, 0], &keys), vec![FAILURE]);
        assert_eq!(handle(&[], &keys), vec![FAILURE]);
        assert_eq!(handle(&[EXTENSION], &keys), vec![FAILURE]);
    }

    #[test]
    fn rsa_signature_verifies() {
        fn strip(m: &[u8]) -> &[u8] {
            &m[m.iter().position(|&b| b != 0).unwrap_or(0)..]
        }
        let key = crate::load(include_str!("../tests/rsa_test_key"), "rsa").unwrap();
        let blob = key.sign(b"hello", crate::FLAG_RSA_SHA2_512).unwrap();
        // Public blob: string "ssh-rsa", mpint e, mpint n (mpints may carry a sign byte).
        let mut r = Reader(&key.public_blob);
        assert_eq!(r.string().unwrap(), b"ssh-rsa");
        let e = strip(r.string().unwrap());
        let n = strip(r.string().unwrap());
        let mut s = Reader(&blob);
        assert_eq!(s.string().unwrap(), b"rsa-sha2-512");
        let signature = s.string().unwrap();
        sig::RsaPublicKeyComponents { n, e }
            .verify(&sig::RSA_PKCS1_2048_8192_SHA512, b"hello", signature)
            .unwrap();
    }

    #[test]
    fn verifies_signatures_of_every_key_type() {
        let ed = crate::generate_ed25519("ed").unwrap();
        let keys = [
            crate::load(&ed.private_openssh, "ed").unwrap(),
            crate::load(include_str!("../tests/ec_test_key"), "ec").unwrap(),
            crate::load(include_str!("../tests/rsa_test_key"), "rsa").unwrap(),
        ];
        for key in &keys {
            for flags in [crate::FLAG_RSA_SHA2_256, crate::FLAG_RSA_SHA2_512] {
                let signature = key.sign(b"session id", flags).unwrap();
                assert!(
                    verify(&key.public_blob, b"session id", &signature),
                    "{key:?}"
                );
                assert!(
                    !verify(&key.public_blob, b"other data", &signature),
                    "{key:?}"
                );
            }
        }
        // A signature by one key doesn't pass for another.
        let signature = keys[0].sign(b"x", 0).unwrap();
        assert!(!verify(&keys[1].public_blob, b"x", &signature));
        assert!(!verify(b"", b"x", &signature));
    }

    #[test]
    fn bound_sessions_name_the_server_and_pin_the_session() {
        let user_key = crate::generate_ed25519("me").unwrap();
        let user_key = crate::load(&user_key.private_openssh, "me").unwrap();
        let host = crate::load(include_str!("../tests/ec_test_key"), "host").unwrap();
        let keys = Recorder(user_key, std::cell::RefCell::new(Vec::new()));
        let blob = keys.0.public_blob.clone();

        // A bad host signature is refused, and the connection stays unbound.
        let mut c = Connection::default();
        let mut forged = session_bind(&host, b"session-1", false);
        let last = forged.len() - 2;
        forged[last] ^= 1;
        assert_eq!(c.handle(&forged, &keys), vec![FAILURE]);

        assert_eq!(
            c.handle(&session_bind(&host, b"session-1", false), &keys),
            vec![SUCCESS]
        );
        // Signing in on that session: the destination is the bound server.
        let reply = c.handle(
            &sign_request(&blob, &userauth(b"session-1", "git"), 0),
            &keys,
        );
        assert_eq!(reply[0], SIGN_RESPONSE);
        assert_eq!(
            keys.1.borrow().last().cloned().flatten(),
            Some(Destination {
                host_key: host.public_blob.clone(),
                user: "git".into(),
                forwarded_through: None,
            })
        );
        // Another session's data, or anything but a sign-in, is refused on a bound connection.
        let asked = keys.1.borrow().len();
        for data in [userauth(b"session-2", "git"), b"anything".to_vec()] {
            assert_eq!(
                c.handle(&sign_request(&blob, &data, 0), &keys),
                vec![FAILURE]
            );
        }
        assert_eq!(keys.1.borrow().len(), asked, "refused before asking");
        // A bound connection can't be bound again.
        assert_eq!(
            c.handle(&session_bind(&host, b"session-2", false), &keys),
            vec![FAILURE]
        );

        // Forwarded: bound for forwarding to the first host, then the remote session.
        let remote = crate::load(include_str!("../tests/rsa_test_key"), "remote").unwrap();
        let mut c = Connection::default();
        assert_eq!(
            c.handle(&session_bind(&host, b"hop", true), &keys),
            vec![SUCCESS]
        );
        // Not for the forwarding session itself.
        assert_eq!(
            c.handle(&sign_request(&blob, &userauth(b"hop", "me"), 0), &keys),
            vec![FAILURE]
        );
        assert_eq!(
            c.handle(&session_bind(&remote, b"far", false), &keys),
            vec![SUCCESS]
        );
        let reply = c.handle(&sign_request(&blob, &userauth(b"far", "me"), 0), &keys);
        assert_eq!(reply[0], SIGN_RESPONSE);
        let d = keys.1.borrow().last().cloned().flatten().unwrap();
        assert_eq!(d.host_key, remote.public_blob);
        assert_eq!(d.forwarded_through, Some(host.public_blob.clone()));

        // Unbound connections (older clients, git signing) sign without a destination.
        let reply = Connection::default().handle(&sign_request(&blob, b"SSHSIG", 0), &keys);
        assert_eq!(reply[0], SIGN_RESPONSE);
        assert_eq!(keys.1.borrow().last().cloned(), Some(None));
    }
}
