//! What is asked of issuers over the network, with OpenSSL as the authority and its OCSP
//! responder, and a function in place of the network. Without `openssl` the test passes
//! without doing anything.

use std::path::Path;
use std::process::Command;

use pkcs11_manager::backend::read_certificates;
use pkcs11_manager::model::{Check, Finding, Level};
use pkcs11_manager::trust::{self, Chain, ChainEnd, TrustStore};

fn openssl(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl runs");
    assert!(output.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn der_of(dir: &Path, name: &str) -> Vec<u8> {
    read_certificates(&std::fs::read(dir.join(format!("{name}.pem"))).unwrap()).unwrap().remove(0)
}

/// A key and a certificate for it, signed by `issuer` with these extensions.
fn issue(dir: &Path, name: &str, issuer: &str, extensions: &str) {
    std::fs::write(dir.join(format!("{name}.ext")), extensions).unwrap();
    openssl(dir, &["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.csr"), "-subj", &format!("/CN={name}")]);
    openssl(
        dir,
        &["x509", "-req", "-in", &format!("{name}.csr"), "-CA", &format!("{issuer}.pem"), "-CAkey", &format!("{issuer}.key"), "-CAcreateserial", "-days", "365", "-extfile", &format!("{name}.ext"), "-out", &format!("{name}.pem")],
    );
}

fn root(dir: &Path, file: &str, name: &str) {
    openssl(dir, &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", &format!("{file}.key"), "-out", &format!("{file}.pem"), "-days", "3650", "-subj", &format!("/CN={name}")]);
}

/// The answer of OpenSSL's responder, signed by `signer`.
fn respond(dir: &Path, question: &[u8], signer: &str, more: &[&str]) -> Vec<u8> {
    std::fs::write(dir.join("question.der"), question).unwrap();
    let (cert, key) = (format!("{signer}.pem"), format!("{signer}.key"));
    let mut args = vec!["ocsp", "-index", "index.txt", "-CA", "sub.pem", "-rsigner", &cert, "-rkey", &key, "-reqin", "question.der", "-respout", "answer.der"];
    args.extend(more);
    openssl(dir, &args);
    std::fs::read(dir.join("answer.der")).unwrap()
}

#[test]
fn issuers_are_asked() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipped: no openssl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-online-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.as_path();
    root(dir, "root", "Root");
    root(dir, "stranger", "Root");
    issue(dir, "sub", "root", "basicConstraints=critical,CA:TRUE\nauthorityInfoAccess=caIssuers;URI:http://ca.test/root.cer\n");
    let leaf = "authorityInfoAccess=OCSP;URI:http://ocsp.test/,caIssuers;URI:https://ca.test/no,caIssuers;URI:http://ca.test/sub.p7c\n";
    for name in ["good", "bad", "unlisted"] {
        issue(dir, name, "sub", leaf);
    }
    issue(dir, "both", "sub", &format!("{leaf}crlDistributionPoints=URI:http://ca.test/list.crl\n"));
    issue(dir, "delegate", "sub", "extendedKeyUsage=OCSPSigning\n");
    issue(dir, "pretender", "sub", "extendedKeyUsage=clientAuth\n");
    issue(dir, "foreign", "stranger", "extendedKeyUsage=OCSPSigning\n");
    let serial = |name: &str| openssl(dir, &["x509", "-in", &format!("{name}.pem"), "-noout", "-serial"]).trim().trim_start_matches("serial=").to_string();
    std::fs::write(
        dir.join("index.txt"),
        format!("V\t491231235959Z\t\t{}\tunknown\t/CN=good\nR\t491231235959Z\t261201120000Z,keyCompromise\t{}\tunknown\t/CN=bad\nV\t491231235959Z\t\t{}\tunknown\t/CN=both\n", serial("good"), serial("bad"), serial("both")),
    )
    .unwrap();
    openssl(dir, &["crl2pkcs7", "-nocrl", "-certfile", "sub.pem", "-outform", "DER", "-out", "sub.p7c"]);
    openssl(dir, &["crl2pkcs7", "-nocrl", "-certfile", "sub.pem", "-out", "sub.p7b"]);
    let (sub, root_der) = (der_of(dir, "sub"), der_of(dir, "root"));
    let now = pkcs11_manager::certinfo::now();

    // Bundles are read like any other certificate file
    for file in ["sub.p7c", "sub.p7b"] {
        assert_eq!(read_certificates(&std::fs::read(dir.join(file)).unwrap()).unwrap(), vec![sub.clone()], "{file}");
    }

    // Missing issuers are downloaded, one after the other, until the chain ends
    let serve = |url: &str, question: Option<&[u8]>| {
        assert!(question.is_none());
        match url {
            "http://ca.test/sub.p7c" => Ok(std::fs::read(dir.join("sub.p7c")).unwrap()),
            "http://ca.test/root.cer" => Ok(root_der.clone()),
            other => panic!("nobody should ask for {other}"),
        }
    };
    let good = der_of(dir, "good");
    let nothing = TrustStore::default();
    let trusted = TrustStore::from_pem(&std::fs::read_to_string(dir.join("root.pem")).unwrap());
    let before = trust::build(&good, &[], &trusted, now);
    assert_eq!(before.end, ChainEnd::Incomplete("sub".into()));
    assert!(trust::checks(&before, false, &[], &trusted).iter().any(|c| c.finding == Finding::IssuerCanBeFetched));
    let done = trust::complete(&good, &[], &trusted, now, &serve);
    assert_eq!((done.chain.end, done.fetched, done.error), (ChainEnd::Trusted, vec![sub.clone()], None));
    // A downloaded root is not trusted for having been downloaded
    let done = trust::complete(&good, &[], &nothing, now, &serve);
    assert_eq!((done.chain.end, done.fetched), (ChainEnd::UntrustedRoot, vec![sub.clone(), root_der.clone()]));
    // What did not sign the certificate is not taken, whatever its name
    let stranger = der_of(dir, "stranger");
    let done = trust::complete(&sub, &[], &nothing, now, &|_, _| Ok(stranger.clone()));
    assert!(done.fetched.is_empty() && done.error.unwrap().contains("not the certificate of the issuer"));
    let done = trust::complete(&sub, &[], &nothing, now, &|_, _| Err("no network".into()));
    assert!(done.fetched.is_empty() && done.error.unwrap().contains("no network"));
    // A chain that ends needs nothing
    let done = trust::complete(&sub, &[], &trusted, now, &|_, _| panic!("nothing is missing"));
    assert!(done.fetched.is_empty() && done.error.is_none());

    // OCSP. Only the first check is of interest: the second is about "sub", which names nobody.
    let chain = |name: &str| -> Chain { trust::build(&der_of(dir, name), std::slice::from_ref(&sub), &trusted, now) };
    let ask = |name: &str, now: i64, signer: &str, more: &[&str]| -> Check {
        trust::revocation(&chain(name), now, &|url, question| {
            assert_eq!(url, "http://ocsp.test/");
            Ok(respond(dir, question.expect("a question is sent"), signer, more))
        })
        .remove(0)
    };
    let check = ask("good", now, "sub", &[]);
    assert_eq!((check.level, check.title.as_str()), (Level::Ok, "good: not revoked"), "{check:#?}");
    let check = ask("good", now, "delegate", &["-ndays", "7"]);
    assert_eq!(check.level, Level::Ok, "{check:#?}");
    let check = ask("bad", now, "delegate", &[]);
    assert_eq!((check.level, check.title.as_str()), (Level::Fail, "bad: revoked"), "{check:#?}");
    assert!(check.detail.contains("2026-12-01") && check.detail.contains("Compromise"), "{check:#?}");
    // Not an answer: unknown certificates, unappointed or foreign signers, old and future answers
    for (name, now, signer, more, why) in [
        ("unlisted", now, "sub", &[] as &[&str], "does not know"),
        ("good", now, "pretender", &[], "could not be verified"),
        ("good", now, "foreign", &[], "could not be verified"),
        ("good", now, "delegate", &["-resp_no_certs"], "could not be verified"),
        ("good", now + 2 * 86_400, "sub", &[], "out of date"),
        ("good", now + 8 * 86_400, "sub", &["-ndays", "7"], "out of date"),
        ("good", now - 3600, "sub", &[], "out of date"),
    ] {
        let check = ask(name, now, signer, more);
        assert!(check.level == Level::Unknown && check.detail.contains(why), "{name} by {signer}: expected “{why}”: {check:#?}");
    }
    // The answer for one certificate does not do for another, nor does a damaged or empty one
    assert_eq!(ask("good", now, "sub", &[]).level, Level::Ok);
    let answer = std::fs::read(dir.join("answer.der")).unwrap();
    let reply = |name: &str, data: Vec<u8>| trust::revocation(&chain(name), now, &move |_, _| Ok(data.clone())).remove(0);
    assert_eq!(reply("good", answer.clone()).level, Level::Ok);
    assert!(reply("bad", answer.clone()).detail.contains("another certificate"));
    // Every cut and every flipped bit, shared out over the processors as each takes a while.
    // Whatever is changed, it never turns into a certificate that was revoked, and never panics.
    let good_chain = chain("good");
    let reply_to_good = |data: Vec<u8>| trust::revocation(&good_chain, now, &move |_, _| Ok(data.clone())).remove(0).level;
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let (answer, reply_to_good) = (&answer, &reply_to_good);
            scope.spawn(move || {
                for place in (worker..answer.len()).step_by(workers) {
                    assert_eq!(reply_to_good(answer[..place].to_vec()), Level::Unknown, "cut to {place}");
                    let mut damaged = answer.clone();
                    damaged[place] ^= 0x01;
                    assert_ne!(reply_to_good(damaged), Level::Fail, "byte {place}");
                }
            });
        }
    });
    assert!(reply("good", vec![0x30, 3, 0x0a, 1, 6]).detail.contains("unauthorized"));
    assert!(reply("good", vec![0x30, 3, 0x0a, 1, 3]).detail.contains("code 3"));

    // Lists come first; the responder is asked only when they settle nothing
    std::fs::write(dir.join("ca.cnf"), "[ca]\ndefault_ca = this\n[this]\ndatabase = empty.txt\ndefault_md = sha256\ndefault_crl_days = 30\n").unwrap();
    std::fs::write(dir.join("empty.txt"), "").unwrap();
    openssl(dir, &["ca", "-config", "ca.cnf", "-cert", "sub.pem", "-keyfile", "sub.key", "-gencrl", "-out", "list.crl"]);
    let list = std::fs::read(dir.join("list.crl")).unwrap();
    let check = trust::revocation(&chain("both"), now, &|url, question| {
        assert!(url.ends_with("list.crl") && question.is_none());
        Ok(list.clone())
    })
    .remove(0);
    assert!(check.level == Level::Ok && check.detail.contains("revocation list"), "{check:#?}");
    let check = trust::revocation(&chain("both"), now, &|_, question| question.map(|q| respond(dir, q, "sub", &[])).ok_or("no list today".into())).remove(0);
    assert!(check.level == Level::Ok && check.detail.contains("OCSP"), "{check:#?}");
    // A list with the right signature that is not for this certificate settles nothing
    for (name, scope, fits) in [
        ("same", "issuingDistributionPoint=critical,@scope\n[scope]\nfullname=URI:http://ca.test/list.crl\n", true),
        ("users", "issuingDistributionPoint=critical,@scope\n[scope]\nonlyuser=TRUE\n", true),
        ("other", "issuingDistributionPoint=critical,@scope\n[scope]\nfullname=URI:http://ca.test/other.crl\n", false),
        ("authorities", "issuingDistributionPoint=critical,@scope\n[scope]\nonlyCA=TRUE\n", false),
        ("reasons", "issuingDistributionPoint=critical,@scope\n[scope]\nonlysomereasons=keyCompromise\n", false),
        ("changes", "2.5.29.27=critical,DER:020101\n", false),
    ] {
        std::fs::write(dir.join("scope.cnf"), format!("[ca]\ndefault_ca = this\n[this]\ndatabase = empty.txt\ndefault_md = sha256\ndefault_crl_days = 30\ncrl_extensions = more\n[more]\n{scope}")).unwrap();
        openssl(dir, &["ca", "-config", "scope.cnf", "-cert", "sub.pem", "-keyfile", "sub.key", "-gencrl", "-out", "scope.crl"]);
        let list = std::fs::read(dir.join("scope.crl")).unwrap();
        let check = trust::revocation(&chain("both"), now, &|_, question| if question.is_none() { Ok(list.clone()) } else { Err("no answer".into()) }).remove(0);
        assert_eq!(check.level, if fits { Level::Ok } else { Level::Unknown }, "{name}: {check:#?}");
        assert_eq!(check.detail.contains("not for this certificate"), !fits, "{name}: {check:#?}");
    }
    // Without the issuer's certificate no question can be put
    let alone = trust::build(&good, &[], &nothing, now);
    let check = trust::revocation(&alone, now, &|_, _| panic!("nothing to ask")).remove(0);
    assert!(check.level == Level::Unknown && check.detail.contains("issuer's certificate"), "{check:#?}");

    let _ = std::fs::remove_dir_all(dir);
}

/// What an issuer may do is written in its certificate, and a name proves nothing.
#[test]
fn issuers_keep_to_their_limits() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipped: no openssl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("pkcs11-manager-limits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.as_path();
    root(dir, "root", "Root");
    issue(dir, "fine", "root", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=clientAuth,emailProtection\n");
    issue(dir, "nosign", "root", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n");
    issue(dir, "web", "root", "basicConstraints=critical,CA:TRUE\nextendedKeyUsage=serverAuth\n");
    issue(dir, "below", "fine", "basicConstraints=critical,CA:TRUE\n");
    for (name, issuer) in [("a", "fine"), ("b", "nosign"), ("c", "web"), ("d", "below")] {
        issue(dir, name, issuer, "extendedKeyUsage=emailProtection\n");
    }
    let trusted = TrustStore::from_pem(&std::fs::read_to_string(dir.join("root.pem")).unwrap());
    let others: Vec<Vec<u8>> = ["fine", "nosign", "web", "below"].iter().map(|n| der_of(dir, n)).collect();
    let now = pkcs11_manager::certinfo::now();
    for (name, problem) in [("a", None), ("b", Some("may not sign certificates")), ("c", Some("may not issue certificates for mail")), ("d", Some("this many authorities"))] {
        let chain = trust::build(&der_of(dir, name), &others, &trusted, now);
        assert_eq!(chain.end, ChainEnd::Trusted, "{name}");
        assert_eq!(chain.problems.len(), usize::from(problem.is_some()), "{name}: {:?}", chain.problems);
        assert!(problem.is_none_or(|p| chain.problems[0].contains(p)), "{name}: {:?}", chain.problems);
    }

    // Certificates that name the trusted root as their issuer, but were made by somebody else.
    // One signature is of a kind that is not verified here: that must not pass for trust.
    openssl(dir, &["req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", "forger.key", "-out", "forger.pem", "-subj", "/CN=Root"]);
    openssl(dir, &["x509", "-req", "-in", "a.csr", "-CA", "forger.pem", "-CAkey", "forger.key", "-CAcreateserial", "-out", "forged.pem"]);
    let chain = trust::build(&der_of(dir, "forged"), &[], &trusted, now);
    let checks = trust::checks(&chain, false, &[], &trusted);
    assert_eq!(chain.end, ChainEnd::Trusted);
    assert!(checks.iter().any(|c| c.level == Level::Warn && c.title == "Issuer not proven"), "{checks:#?}");
    assert!(!checks.iter().any(|c| c.level == Level::Ok), "{checks:#?}");

    // RSA-PSS, with each hash, several lengths of salt, and SHA-1 as the default
    let rsa_root = |file: &str| {
        openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{file}.key"), "-out", &format!("{file}.pem"), "-days", "3650", "-subj", "/CN=RSA Root"]);
    };
    rsa_root("rsa");
    rsa_root("other");
    let rsa_trusted = TrustStore::from_pem(&std::fs::read_to_string(dir.join("rsa.pem")).unwrap());
    let pss = |ca: &str, hash: &str, mask: &str, salt: &str| {
        let (ca_cert, ca_key) = (format!("{ca}.pem"), format!("{ca}.key"));
        let (mask, salt) = (format!("rsa_mgf1_md:{mask}"), format!("rsa_pss_saltlen:{salt}"));
        openssl(dir, &["x509", "-req", "-in", "a.csr", "-CA", &ca_cert, "-CAkey", &ca_key, "-CAcreateserial", hash, "-sigopt", "rsa_padding_mode:pss", "-sigopt", &mask, "-sigopt", &salt, "-out", "pss.pem"]);
        der_of(dir, "pss")
    };
    for (hash, mask, salt) in [("-sha256", "sha256", "32"), ("-sha384", "sha384", "48"), ("-sha512", "sha512", "64"), ("-sha256", "sha256", "0"), ("-sha256", "sha256", "20"), ("-sha1", "sha1", "20")] {
        let der = pss("rsa", hash, mask, salt);
        let chain = trust::build(&der, &[], &rsa_trusted, now);
        assert!(chain.end == ChainEnd::Trusted && chain.unverified.is_empty(), "{hash} {salt}: {chain:?}");
        let checks = trust::checks(&chain, false, &[], &rsa_trusted);
        assert!(checks.iter().any(|c| c.title == "Trusted issuer"), "{checks:#?}");
        assert_eq!(checks.iter().any(|c| c.title == "Weak signature"), hash == "-sha1", "{checks:#?}");
        // One bit changed in the signature
        let mut damaged = der.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(matches!(trust::build(&damaged, &[], &rsa_trusted, now).end, ChainEnd::Broken(_)), "{hash} {salt}");
    }
    assert!(matches!(trust::build(&pss("other", "-sha256", "sha256", "32"), &[], &rsa_trusted, now).end, ChainEnd::Broken(_)));
    // Two hashes in one signature are not verified here, and not called wrong either
    assert_eq!(trust::build(&pss("rsa", "-sha256", "sha512", "32"), &[], &rsa_trusted, now).unverified.len(), 1);

    // SHA-1
    openssl(dir, &["x509", "-req", "-in", "a.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-sha1", "-out", "old.pem"]);
    let chain = trust::build(&der_of(dir, "old"), &[], &trusted, now);
    assert!(trust::checks(&chain, false, &[], &trusted).iter().any(|c| c.title == "Weak signature"), "{chain:?}");

    let _ = std::fs::remove_dir_all(dir);
}
