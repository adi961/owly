//! Contacts Only (§7): who a peer is, by Apple's word, and whether that
//! person is one of the user's contacts.
//!
//! A sender that asks to send presents two things: a validation record, CMS
//! signed by Apple, with the SHA-256 of every email address and phone number
//! verified for its Apple ID and the account's `altDsID`; and, on `/Ask`, a
//! client certificate Apple issued for that account (`CN=com.apple.idms.
//! appleid.prd.<altDsID>`). A sender is a contact when the record's
//! signature verifies, the certificate chains to Apple and names the
//! record's account (a record alone can be replayed: any prober gets it),
//! and one of the record's hashes is a contact's. A computer name is never
//! trusted: anybody can call a phone anything.
//!
//! Ported from omdrop-plugin's omdrop-proto `contacts.rs` and
//! omdrop-identity `applecheck.rs` (MIT, Netmojo Systems; apple/LICENSE.omdrop),
//! which measured this on real transfers. openssl does the cryptography, as
//! there, with Apple's certificates in `apple/` (their keys are the ones
//! Apple publishes at apple.com/certificateauthority).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// The subject prefix of an Apple-issued AirDrop client certificate.
const CN_PREFIX: &str = "com.apple.idms.appleid.prd.";
/// The subject prefix of the certificate Apple signs records with.
const RECORD_SIGNER_PREFIX: &str = "AppleIDValidationRecordSigning";
/// Seconds from 1970 to 2001, the epoch of a plist date.
const APPLE_EPOCH: f64 = 978_307_200.0;

/// Apple's certificates: the root, the CA that issues the record-signing
/// certificate (the only anchor a record may chain to: anchored at the
/// root, any Apple ID's own certificate could sign a record claiming
/// anyone's hashes), and the intermediates a sender's leaf needs.
#[derive(Clone)]
pub struct Apple {
    root: Vec<u8>,
    record_ca: Vec<u8>,
    intermediates: Vec<u8>,
}

impl Default for Apple {
    fn default() -> Self {
        let record_ca = include_bytes!("../apple/apple-aai2-ca.pem").to_vec();
        Apple {
            root: include_bytes!("../apple/apple_root_ca.pem").to_vec(),
            intermediates: [
                include_bytes!("../apple/apple-aai-ca.pem").as_slice(),
                &record_ca,
            ]
            .concat(),
            record_ca,
        }
    }
}

/// What a validation record says, once Apple's signature checks out.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// `altDsID`: the Apple account.
    pub account: String,
    /// `ValidatedEmailHashes` and `ValidatedPhoneHashes`, lowercase hex.
    pub hashes: BTreeSet<String>,
    pub expired: bool,
}

impl Apple {
    /// The certificates in `dir` instead (`root.pem`, `record-ca.pem`,
    /// `intermediates.pem`): a test's own CA.
    pub fn from_dir(dir: &Path) -> std::io::Result<Self> {
        Ok(Apple {
            root: fs::read(dir.join("root.pem"))?,
            record_ca: fs::read(dir.join("record-ca.pem"))?,
            intermediates: fs::read(dir.join("intermediates.pem"))?,
        })
    }

    /// The record's contents, if one `AppleIDValidationRecordSigning…`
    /// certificate issued by the record CA signed it.
    pub fn verify_record(&self, record: &[u8]) -> Option<Record> {
        if record.is_empty() {
            return None;
        }
        let dir = Workdir::new()?;
        let ca = dir.write("ca.pem", &self.record_ca)?;
        let (out, signer) = (dir.path("out.plist"), dir.path("signer.pem"));
        // -no-CApath -no-CAstore: -CAfile adds to the system's store, whose
        // every CA could otherwise anchor a signer. -purpose any: the signer
        // is no S/MIME certificate.
        let args = [
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-CAfile",
            &ca,
            "-no-CApath",
            "-no-CAstore",
            "-partial_chain",
            "-purpose",
            "any",
            "-signer",
            &signer,
            "-out",
            &out,
        ];
        openssl(&args, Some(record))?;
        let signers = fs::read_to_string(&signer).ok()?;
        if signers.matches("-----BEGIN CERTIFICATE-----").count() != 1
            || !common_name(&signer)?.starts_with(RECORD_SIGNER_PREFIX)
        {
            return None;
        }
        record_from_plist(&fs::read(&out).ok()?, now())
    }

    /// The account a DER certificate names, if it chains to Apple's root.
    pub fn certificate_account(&self, der: &[u8]) -> Option<String> {
        let dir = Workdir::new()?;
        let ca = dir.write("ca.pem", &self.root)?;
        let chain = dir.write("chain.pem", &self.intermediates)?;
        let leaf = dir.path("leaf.pem");
        openssl(&["x509", "-inform", "DER", "-out", &leaf], Some(der))?;
        let args = [
            "verify",
            "-CAfile",
            &ca,
            "-no-CApath",
            "-no-CAstore",
            "-purpose",
            "any",
            "-untrusted",
            &chain,
            &leaf,
        ];
        openssl(&args, None)?;
        common_name(&leaf)?
            .strip_prefix(CN_PREFIX)
            .map(str::to_owned)
    }
}

/// The people whose transfers are welcome: names and the hashes of their
/// addresses. `own` is this user's account (from their own record), whose
/// devices are always welcome.
#[derive(Debug, Default, Clone)]
pub struct Contacts {
    people: Vec<(String, BTreeSet<String>)>,
    pub own: Option<String>,
}

impl Contacts {
    /// The contacts in a folder of vCards (`*.vcf`, also in its folders,
    /// as vdirsyncer keeps an address book), or one vCard file. A phone
    /// number without its country code gets `country`'s (49: Germany),
    /// as Apple's hashes have it. A missing place is nobody.
    pub fn load(path: &Path, country: &str) -> Self {
        let mut text = String::new();
        let mut folders = vec![path.to_path_buf()];
        while let Some(place) = folders.pop() {
            match fs::read_dir(&place) {
                Ok(entries) => folders.extend(entries.flatten().map(|entry| entry.path())),
                Err(_)
                    if place
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("vcf")) =>
                {
                    text.push_str(&fs::read_to_string(&place).unwrap_or_default());
                    text.push('\n');
                }
                Err(_) => {}
            }
        }
        Contacts::parse(&text, country)
    }

    /// vCards (RFC 6350): each card's FN, EMAIL and TEL.
    pub fn parse(text: &str, country: &str) -> Self {
        // Folded lines go on with a space or a tab.
        let unfolded = text
            .replace("\r\n", "\n")
            .replace("\n ", "")
            .replace("\n\t", "");
        let mut people = Vec::new();
        let mut card: Option<(String, BTreeSet<String>)> = None;
        for line in unfolded.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            // "item1.EMAIL;type=INTERNET" is EMAIL.
            let name = key.split(';').next().unwrap_or_default();
            let name = name
                .rsplit('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            match (name.as_str(), value.trim(), &mut card) {
                ("BEGIN", v, _) if v.eq_ignore_ascii_case("VCARD") => {
                    card = Some((String::new(), BTreeSet::new()))
                }
                ("END", _, card @ Some(_)) => {
                    people.extend(card.take().filter(|(_, hashes)| !hashes.is_empty()))
                }
                ("FN", v, Some((fn_name, _))) => {
                    *fn_name = v.replace("\\,", ",").replace("\\;", ";")
                }
                ("EMAIL", v, Some((_, hashes))) => hashes.extend(
                    normalize(v.trim_start_matches("mailto:"), country).map(|a| sha256(&a)),
                ),
                ("TEL", v, Some((_, hashes))) => hashes
                    .extend(normalize(v.trim_start_matches("tel:"), country).map(|a| sha256(&a))),
                _ => {}
            }
        }
        Contacts { people, own: None }
    }

    /// The contact a verified record belongs to: "You" for this user's own
    /// account, else the first person with one of its hashes.
    pub fn who(&self, record: &Record) -> Option<String> {
        if self.own.as_deref() == Some(record.account.as_str()) {
            return Some("You".into());
        }
        self.people
            .iter()
            .find(|(_, hashes)| !hashes.is_disjoint(&record.hashes))
            .map(|(name, _)| name.clone())
    }

    /// The contact a sender is: a valid record, bound to the client
    /// certificate it presented, of someone in the list.
    pub fn sender(
        &self,
        apple: &Apple,
        record: Option<&[u8]>,
        certificate: Option<&[u8]>,
    ) -> Option<String> {
        let record = apple.verify_record(record?).filter(|r| !r.expired)?;
        let account = apple.certificate_account(certificate?)?;
        (account == record.account)
            .then(|| self.who(&record))
            .flatten()
    }

    /// Whether a `/Discover` sender may see us in Contacts Only mode: its
    /// record is Apple's and a contact's (or the user's own). No certificate
    /// comes with `/Discover`, so a replayed record passes: it only decides
    /// who sees the name, and `/Ask` checks the certificate. A sender whose
    /// record is missing or can't be checked does not see us (omdrop lets
    /// it, so that a phone that leaves out its record still finds it; here
    /// nobody unknown is to see this computer).
    pub fn may_discover(&self, apple: &Apple, record: Option<&[u8]>) -> bool {
        match record
            .and_then(|r| apple.verify_record(r))
            .filter(|r| !r.expired)
        {
            Some(record) => self.who(&record).is_some(),
            None => false,
        }
    }
}

/// An address as AirDrop hashes it: an email lowercased, a phone number its
/// digits with the country code (`+49 170 1234567`, `0049 170 1234567` and,
/// with `country` 49, `0170 1234567` are all `491701234567`). Anything else
/// is none.
pub fn normalize(address: &str, country: &str) -> Option<String> {
    let address = address.trim();
    if address.contains('@') {
        return Some(address.to_lowercase());
    }
    let digits: String = address.chars().filter(char::is_ascii_digit).collect();
    let international = if address.starts_with('+') {
        digits
    } else if let Some(rest) = digits.strip_prefix("00") {
        rest.to_string()
    } else if let Some(rest) = digits.strip_prefix('0') {
        format!("{country}{rest}")
    } else {
        digits
    };
    (!international.is_empty()).then_some(international)
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A record's property list, once its signature verified: Apple's, so a
/// plain parser will do.
fn record_from_plist(payload: &[u8], now: f64) -> Option<Record> {
    let value = plist::Value::from_reader(std::io::Cursor::new(payload)).ok()?;
    let dict = value.as_dictionary()?;
    let mut hashes = BTreeSet::new();
    for key in ["ValidatedEmailHashes", "ValidatedPhoneHashes"] {
        for hash in dict
            .get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            hashes.extend(hash.as_string().map(str::to_lowercase));
        }
    }
    let valid_as_of = dict.get("ValidAsOf").and_then(|v| v.as_date()).map(|date| {
        let time = SystemTime::from(date);
        time.duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    });
    let duration = dict.get("SuggestValidDuration").and_then(|v| {
        v.as_real()
            .or_else(|| v.as_signed_integer().map(|i| i as f64))
    });
    let expired = matches!((valid_as_of, duration), (Some(from), Some(d)) if from + d < now);
    Some(Record {
        account: dict
            .get("altDsID")
            .and_then(|v| v.as_string())
            .unwrap_or_default()
            .to_owned(),
        hashes,
        expired,
    })
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(APPLE_EPOCH, |d| d.as_secs_f64())
}

/// openssl with these arguments and `input` on stdin; None if it fails.
fn openssl(args: &[&str], input: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(input) = input {
        child.stdin.take()?.write_all(input).ok()?;
    }
    let out = child.wait_with_output().ok()?;
    out.status.success().then_some(out.stdout)
}

/// The common name of a PEM certificate's subject. (`-nameopt multiline`:
/// the one-line form differs between OpenSSL versions.)
fn common_name(pem: &str) -> Option<String> {
    let out = openssl(
        &[
            "x509",
            "-in",
            pem,
            "-noout",
            "-subject",
            "-nameopt",
            "multiline",
        ],
        None,
    )?;
    String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|line| line.split_once('='))
        .rfind(|(key, _)| key.trim() == "commonName")
        .map(|(_, value)| value.trim().to_owned())
}

/// A private temporary folder for openssl's files.
struct Workdir(tempfile::TempDir);

impl Workdir {
    fn new() -> Option<Self> {
        tempfile::Builder::new()
            .prefix("owly-contacts.")
            .tempdir()
            .ok()
            .map(Workdir)
    }

    fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_string_lossy().into_owned()
    }

    fn write(&self, name: &str, data: &[u8]) -> Option<String> {
        let path: PathBuf = self.0.path().join(name);
        fs::write(&path, data).ok()?;
        Some(path.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_normalized_as_airdrop_hashes_them() {
        assert_eq!(
            normalize(" Maria@Example.com ", "49"),
            Some("maria@example.com".into())
        );
        for phone in ["+49 (170) 123-4567", "0049 170 1234567", "0170 1234567"] {
            assert_eq!(
                normalize(phone, "49"),
                Some("491701234567".into()),
                "{phone}"
            );
        }
        assert_eq!(
            normalize("+1 (234) 567-8901", "49"),
            Some("12345678901".into())
        );
        assert_eq!(normalize("  ", "49"), None);
        assert_eq!(
            sha256("a"),
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
        );
    }

    #[test]
    fn a_contact_is_found_by_any_hash_and_the_own_account_is_you() {
        let contacts = Contacts {
            own: Some("me".into()),
            ..Contacts::parse(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Maria\r\nitem1.EMAIL;type=INTERNET:maria@exam\r\n ple.com\r\n\
                 TEL;type=CELL:0170 1\r\nEND:VCARD\r\nBEGIN:VCARD\nFN:Tom\nEMAIL:tom@example.com\nEND:VCARD\n\
                 BEGIN:VCARD\nFN:Nobody\nEND:VCARD\n",
                "49",
            )
        };
        let record = |account: &str, address: &str| Record {
            account: account.into(),
            hashes: [sha256(address)].into(),
            expired: false,
        };
        assert_eq!(contacts.who(&record("x", "491701")), Some("Maria".into()));
        assert_eq!(
            contacts.who(&record("x", "maria@example.com")),
            Some("Maria".into())
        );
        assert_eq!(
            contacts.people.len(),
            2,
            "a card without addresses is nobody"
        );
        assert_eq!(
            contacts.who(&record("x", "tom@example.com")),
            Some("Tom".into())
        );
        assert_eq!(contacts.who(&record("x", "jane@example.com")), None);
        assert_eq!(
            contacts.who(&record("me", "jane@example.com")),
            Some("You".into())
        );
    }

    /// A CA of the test's own in Apple's shape: a root, an intermediate for
    /// accounts, one for the record signer; an account's certificate; a
    /// record of `addresses` signed by `signer_cn`.
    pub struct FakeApple {
        pub dir: tempfile::TempDir,
    }

    impl FakeApple {
        pub fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let fake = FakeApple { dir };
            fake.ca("root", None, "Fake Root");
            fake.ca("aai", Some("root"), "Fake AAI");
            fake.ca("record-ca", Some("root"), "Fake AAI 2");
            fs::write(
                fake.file("root.pem"),
                fs::read(fake.file("root.crt")).unwrap(),
            )
            .unwrap();
            fs::write(
                fake.file("record-ca.pem"),
                fs::read(fake.file("record-ca.crt")).unwrap(),
            )
            .unwrap();
            let chain = [
                fs::read(fake.file("aai.crt")).unwrap(),
                fs::read(fake.file("record-ca.crt")).unwrap(),
            ]
            .concat();
            fs::write(fake.file("intermediates.pem"), chain).unwrap();
            fake
        }

        fn file(&self, name: &str) -> String {
            self.dir.path().join(name).to_string_lossy().into_owned()
        }

        fn run(&self, args: &[&str]) {
            let ok = Command::new("openssl")
                .args(args)
                .current_dir(self.dir.path())
                .stderr(Stdio::null())
                .stdout(Stdio::null())
                .status()
                .unwrap()
                .success();
            assert!(ok, "openssl {args:?}");
        }

        /// `<name>.key`, `<name>.crt`: a CA, or a leaf when `ca` is false.
        fn cert(&self, name: &str, issuer: Option<&str>, cn: &str, ca: bool) {
            let subject = format!("/CN={cn}");
            let ext = if ca {
                "basicConstraints=critical,CA:true\nkeyUsage=keyCertSign,cRLSign,digitalSignature"
            } else {
                "basicConstraints=CA:false\nkeyUsage=digitalSignature"
            };
            fs::write(self.file(&format!("{name}.ext")), ext).unwrap();
            let (key, csr, crt, extfile) = (
                format!("{name}.key"),
                format!("{name}.csr"),
                format!("{name}.crt"),
                format!("{name}.ext"),
            );
            self.run(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                &key,
                "-subj",
                &subject,
                "-out",
                &csr,
            ]);
            match issuer {
                None => self.run(&[
                    "x509", "-req", "-in", &csr, "-key", &key, "-days", "30", "-extfile", &extfile,
                    "-out", &crt,
                ]),
                Some(issuer) => self.run(&[
                    "x509",
                    "-req",
                    "-in",
                    &csr,
                    "-CA",
                    &format!("{issuer}.crt"),
                    "-CAkey",
                    &format!("{issuer}.key"),
                    "-CAcreateserial",
                    "-days",
                    "30",
                    "-extfile",
                    &extfile,
                    "-out",
                    &crt,
                ]),
            }
        }

        fn ca(&self, name: &str, issuer: Option<&str>, cn: &str) {
            self.cert(name, issuer, cn, true);
        }

        /// A client certificate for `account`, DER.
        pub fn account_certificate(&self, account: &str) -> Vec<u8> {
            self.cert("leaf", Some("aai"), &format!("{CN_PREFIX}{account}"), false);
            self.run(&[
                "x509", "-in", "leaf.crt", "-outform", "DER", "-out", "leaf.der",
            ]);
            fs::read(self.file("leaf.der")).unwrap()
        }

        /// A record of `account` with `addresses`, signed by a certificate
        /// named `signer_cn` from `issuer`, valid for `seconds`.
        pub fn record(
            &self,
            account: &str,
            addresses: &[&str],
            signer_cn: &str,
            issuer: &str,
            seconds: i64,
        ) -> Vec<u8> {
            let mut dict = plist::Dictionary::new();
            dict.insert("altDsID".into(), account.into());
            let hashes: Vec<plist::Value> = addresses
                .iter()
                .map(|a| plist::Value::String(sha256(&normalize(a, "49").unwrap())))
                .collect();
            dict.insert("ValidatedEmailHashes".into(), plist::Value::Array(hashes));
            dict.insert(
                "ValidAsOf".into(),
                plist::Value::Date(SystemTime::now().into()),
            );
            dict.insert(
                "SuggestValidDuration".into(),
                plist::Value::Integer(seconds.into()),
            );
            plist::Value::Dictionary(dict)
                .to_file_xml(self.file("record.plist"))
                .unwrap();
            self.cert("signer", Some(issuer), signer_cn, false);
            self.run(&[
                "cms",
                "-sign",
                "-binary",
                "-nodetach",
                "-outform",
                "DER",
                "-in",
                "record.plist",
                "-signer",
                "signer.crt",
                "-inkey",
                "signer.key",
                "-out",
                "record.cms",
            ]);
            fs::read(self.file("record.cms")).unwrap()
        }

        pub fn apple(&self) -> Apple {
            Apple::from_dir(self.dir.path()).unwrap()
        }
    }

    #[test]
    fn a_sender_is_a_contact_only_with_a_signed_record_bound_to_its_certificate() {
        let fake = FakeApple::new();
        let apple = fake.apple();
        let contacts = Contacts::parse(
            "BEGIN:VCARD\nFN:Maria\nEMAIL:maria@example.com\nEND:VCARD\n",
            "49",
        );
        let signer = "AppleIDValidationRecordSigning05";
        let record = fake.record("acct-1", &["maria@example.com"], signer, "record-ca", 3600);
        let certificate = fake.account_certificate("acct-1");
        assert_eq!(apple.verify_record(&record).unwrap().account, "acct-1");
        assert_eq!(
            contacts.sender(&apple, Some(&record), Some(&certificate)),
            Some("Maria".into())
        );
        assert!(contacts.may_discover(&apple, Some(&record)));

        // Another account's certificate: a replayed record.
        let other = fake.account_certificate("acct-2");
        assert_eq!(contacts.sender(&apple, Some(&record), Some(&other)), None);
        // No certificate, no record.
        assert_eq!(contacts.sender(&apple, Some(&record), None), None);
        assert_eq!(contacts.sender(&apple, None, Some(&certificate)), None);
        // A stranger's record: not discovered, not a contact.
        let stranger = fake.record("acct-3", &["jane@example.com"], signer, "record-ca", 3600);
        assert!(!contacts.may_discover(&apple, Some(&stranger)));
        // Signed by an account's certificate, not the record signer's CA; an
        // expired one; a signer of another name.
        let forged = fake.record("acct-1", &["maria@example.com"], signer, "aai", 3600);
        assert_eq!(apple.verify_record(&forged), None);
        let old = fake.record("acct-1", &["maria@example.com"], signer, "record-ca", -10);
        assert!(apple.verify_record(&old).unwrap().expired);
        assert_eq!(
            contacts.sender(&apple, Some(&old), Some(&certificate)),
            None
        );
        let misnamed = fake.record(
            "acct-1",
            &["maria@example.com"],
            "Somebody",
            "record-ca",
            3600,
        );
        assert_eq!(apple.verify_record(&misnamed), None);
        // No record, or one openssl can't read: not seen.
        assert!(!contacts.may_discover(&apple, Some(b"junk")));
        assert!(!contacts.may_discover(&apple, None));
    }
}
