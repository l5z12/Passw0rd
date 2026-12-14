//! The root certificate a server's TLS chain ends at, as Windows builds the chain.
//!
//! Passw0rd remembers the root of each self-hosted Bitwarden server on first use and refuses a
//! chain that ends at another one (`passw0rd_bitwarden::trust`). The root, not the server's own
//! key: certificates get renewed with new keys every few months (Let's Encrypt's default), but a
//! renewal comes from the same root. Someone intercepting the connection (a proxy, or a root
//! certificate planted in the user's store) has to present a chain to a root of their own.

/// A chain's trust anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRoot {
    /// The root's `SubjectPublicKeyInfo`, DER.
    pub spki: Vec<u8>,
    /// The root's display name ("ISRG Root X1").
    pub subject: String,
}

/// Builds the chain for `end_entity` (DER) with the `intermediates` the server sent, the way
/// Windows validates it, and returns its root. `None` if no chain can be built.
#[must_use]
pub fn chain_root(end_entity: &[u8], intermediates: &[&[u8]]) -> Option<ChainRoot> {
    imp::chain_root(end_entity, intermediates)
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn chain_root(_: &[u8], _: &[&[u8]]) -> Option<super::ChainRoot> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::ChainRoot;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddEncodedCertificateToStore,
        CertCloseStore, CertCreateCertificateContext, CertFreeCertificateChain,
        CertFreeCertificateContext, CertGetCertificateChain, CertGetNameStringW, CertOpenStore,
        CryptEncodeObjectEx, HCERTSTORE, X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
    };

    struct Store(HCERTSTORE);
    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: opened by CertOpenStore, closed once.
            unsafe { CertCloseStore(self.0, 0) };
        }
    }

    struct Cert(*mut CERT_CONTEXT);
    impl Drop for Cert {
        fn drop(&mut self) {
            // SAFETY: created by CertCreateCertificateContext, freed once.
            unsafe { CertFreeCertificateContext(self.0) };
        }
    }

    struct Chain(*mut CERT_CHAIN_CONTEXT);
    impl Drop for Chain {
        fn drop(&mut self) {
            // SAFETY: returned by CertGetCertificateChain, freed once.
            unsafe { CertFreeCertificateChain(self.0) };
        }
    }

    pub(super) fn chain_root(end_entity: &[u8], intermediates: &[&[u8]]) -> Option<ChainRoot> {
        // SAFETY: every pointer passed is valid for the stated length; every handle and context
        // is owned by a guard above and released when it goes out of scope; the chain's elements
        // are read while the chain context is alive.
        unsafe {
            let store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null());
            if store.is_null() {
                return None;
            }
            let store = Store(store);
            for der in intermediates {
                CertAddEncodedCertificateToStore(
                    store.0,
                    X509_ASN_ENCODING,
                    der.as_ptr(),
                    u32::try_from(der.len()).ok()?,
                    CERT_STORE_ADD_ALWAYS,
                    std::ptr::null_mut(),
                );
            }
            let leaf = CertCreateCertificateContext(
                X509_ASN_ENCODING,
                end_entity.as_ptr(),
                u32::try_from(end_entity.len()).ok()?,
            );
            if leaf.is_null() {
                return None;
            }
            let leaf = Cert(leaf);
            let para = CERT_CHAIN_PARA {
                cbSize: u32::try_from(size_of::<CERT_CHAIN_PARA>()).ok()?,
                ..CERT_CHAIN_PARA::default()
            };
            let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
            if CertGetCertificateChain(
                std::ptr::null_mut(),
                leaf.0,
                std::ptr::null(),
                store.0,
                &raw const para,
                0,
                std::ptr::null(),
                &raw mut chain,
            ) == 0
                || chain.is_null()
            {
                return None;
            }
            let chain = Chain(chain);
            let context = &*chain.0;
            if context.cChain == 0 || context.rgpChain.is_null() {
                return None;
            }
            let simple = (*context.rgpChain).as_ref()?;
            if simple.cElement == 0 || simple.rgpElement.is_null() {
                return None;
            }
            let elements = std::slice::from_raw_parts(simple.rgpElement, simple.cElement as usize);
            let last = (*elements.last()?).as_ref()?;
            let root = last.pCertContext.as_ref()?;
            let info = root.pCertInfo.as_ref()?;

            let key = (&raw const info.SubjectPublicKeyInfo).cast();
            let mut len = 0u32;
            if CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                key,
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
                &raw mut len,
            ) == 0
            {
                return None;
            }
            let mut spki = vec![0u8; len as usize];
            if CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                key,
                0,
                std::ptr::null(),
                spki.as_mut_ptr().cast(),
                &raw mut len,
            ) == 0
            {
                return None;
            }
            spki.truncate(len as usize);

            let mut name = [0u16; 512];
            let n = CertGetNameStringW(
                root,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                name.as_mut_ptr(),
                u32::try_from(name.len()).ok()?,
            ) as usize;
            // The count includes the terminating NUL.
            let subject = String::from_utf16_lossy(&name[..n.saturating_sub(1).min(name.len())]);
            Some(ChainRoot { spki, subject })
        }
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::expect_used)]
mod tests {
    /// A root from the machine's trusted roots is its own chain's root.
    #[test]
    fn a_trusted_root_is_its_own_root() {
        use windows_sys::Win32::Security::Cryptography::{
            CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
        };
        let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        // SAFETY: opens the user's view of the trusted roots read-only; the first certificate's
        // bytes are copied before the store closes.
        let der = unsafe {
            let store = CertOpenSystemStoreW(0, name.as_ptr());
            assert!(!store.is_null());
            let cert = CertEnumCertificatesInStore(store, std::ptr::null());
            assert!(!cert.is_null());
            let c = &*cert;
            let der =
                std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec();
            windows_sys::Win32::Security::Cryptography::CertFreeCertificateContext(cert);
            CertCloseStore(store, 0);
            der
        };
        let root = super::chain_root(&der, &[]).expect("a chain");
        assert_eq!(root.spki.first(), Some(&0x30), "DER SEQUENCE");
        assert!(!root.subject.is_empty());
        // Same input, same answer.
        assert_eq!(super::chain_root(&der, &[]), Some(root));
        assert_eq!(super::chain_root(b"not a certificate", &[]), None);
    }
}
