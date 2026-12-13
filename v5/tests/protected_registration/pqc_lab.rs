//! Exercise Node/OpenSSL signing against RustCrypto verification. No secret
//! material leaves the ephemeral test signer. Reuse the ordinary node and
//! replay fixtures so these tests also cover the real transaction paths.
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};
use timecurrency_v5::{pqc, sigcache};

struct Cosigner {
    child: Child,
    out: BufReader<ChildStdout>,
    pin: String,
}

impl Cosigner {
    fn new() -> Self {
        let mut child = Command::new("node")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["--input-type=module", "-e", r#"
                import { createInterface } from 'node:readline';
                import { generatePqKeys, pqPin, countersignPqAction, pqRotationOperation } from '../client-v4/pqc-lab.mjs';
                const keys = generatePqKeys(), pin = pqPin(keys);
                console.log(pin);
                for await (const line of createInterface({input: process.stdin})) {
                    if (line.startsWith('{')) {
                        console.log(JSON.stringify(pqRotationOperation(JSON.parse(line), keys, pin)));
                        continue;
                    }
                    const tx = countersignPqAction(Buffer.from(line, 'base64'), keys, pin);
                    console.log(tx.toString('base64'));
                }
            "#])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("Node 26");
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut pin = String::new();
        out.read_line(&mut pin).unwrap();
        assert_eq!(
            pin.trim().len(),
            128,
            "Node 26 with OpenSSL PQ support is required"
        );
        Self {
            child,
            out,
            pin: pin.trim().to_owned(),
        }
    }

    fn rotate(&mut self, network: &str, id: u64, old: &str) -> Value {
        let request = json!({"networkId": network, "accountId": id.to_string(), "version": "1", "currentPin": old});
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut answer = String::new();
        self.out.read_line(&mut answer).unwrap();
        serde_json::from_str(&answer).unwrap()
    }

    fn sign(&mut self, inner: &[u8]) -> Vec<u8> {
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}",
            STANDARD.encode(inner)
        )
        .unwrap();
        let mut answer = String::new();
        self.out.read_line(&mut answer).unwrap();
        let raw = STANDARD.decode(answer.trim()).unwrap();
        assert_eq!(raw.len(), inner.len() + pqc::TRAILER);
        assert_eq!(&raw[..inner.len()], inner);
        raw
    }
}

impl Drop for Cosigner {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn laboratory(first: &str) -> Genesis {
    let mut genesis = protected();
    // Only account zero sends in these fixtures. Reserve unique dummy
    // commitments for the unused accounts.
    genesis.pqc_lab_v1 = genesis
        .ledger
        .accounts
        .iter()
        .map(|account| pqc::AccountPin {
            id: account.id,
            pin: if account.id == 0 {
                first.to_owned()
            } else {
                hex::encode([account.id as u8; 64])
            },
        })
        .collect();
    genesis
}

#[test]
fn genesis_is_all_or_nothing_and_network_bound() {
    let original = protected();
    let mut text = serde_json::to_value(&original).unwrap();
    assert!(text.get("pqc_lab_v1").is_none());
    text["pqc_lab_v1"] = json!([]);
    assert!(serde_json::from_value::<Genesis>(text).is_err());
    let lab = laboratory(&"ab".repeat(64));
    let network = lab.network_id().unwrap();
    assert_ne!(network, original.network_id().unwrap());
    assert_ne!(network, laboratory(&"cd".repeat(64)).network_id().unwrap());
    for bad in [
        "00".repeat(64),
        "AA".repeat(64),
        "01".repeat(64),
        "ab".repeat(63),
    ] {
        assert!(laboratory(&bad).validate().is_err());
    }
    let mut wrong = lab.clone();
    wrong.pqc_lab_v1.swap(0, 1);
    assert!(wrong.validate().is_err());
    let mut missing = lab.clone();
    missing.pqc_lab_v1.pop();
    assert!(missing.validate().is_err());
    let mut disabled = lab.clone();
    disabled.protected_registration = false;
    assert!(disabled.validate().is_err());
    let mut production = lab;
    production.profile = pos::Profile::Production;
    assert!(
        production
            .validate()
            .unwrap_err()
            .to_string()
            .contains("laboratory")
    );
    assert_eq!(
        pqc::registration_commitment(&[0xab; 32], &[0xcd; 64]),
        "d63b162c8662faa8e23ffdd3bec829be12c22f76b406a34fa8317f7cb9a07636"
    );
}

#[test]
fn a_payment_needs_all_three_signatures_in_mempool_proposal_and_replay() {
    let mut owner = Cosigner::new();
    let mut other = Cosigner::new();
    let mut chain = Chain::new(laboratory(&owner.pin));
    for _ in 0..5 {
        chain.block(MINUTE, vec![]);
    }
    let inner = chain.transfer(0, 1, SHOP, 12345);
    let signed = owner.sign(&inner);
    assert!(sigcache::signature_valid(&signed));
    chain.engine.validate_tx(&signed).unwrap();
    chain
        .engine
        .check_state()
        .unwrap()
        .admit(&signed, SigStatus::Unknown)
        .unwrap();
    // The independently valid Ed25519 action and an unrelated, valid PQ
    // pair must both be refused, including after warming the cache.
    assert!(sigcache::signature_valid(&inner));
    assert!(chain.refuses(&inner).contains("mandatory PQ"));
    let swapped = other.sign(&inner);
    assert!(sigcache::signature_valid(&swapped));
    assert!(chain.refuses(&swapped).contains("do not match"));
    let n = inner.len();
    for at in [n - 1, n, n + 5, n + 2597, n + 2661, signed.len() - 1] {
        let mut bad = signed.clone();
        bad[at] ^= 1;
        assert!(!sigcache::signature_valid(&bad));
        assert!(chain.engine.validate_tx(&bad).is_err());
    }
    let mut extra = signed.clone();
    extra.push(0);
    chain.refuses(&extra);
    chain.refuses(&signed[..signed.len() - 1]);
    let wrong_ed = owner.sign(&chain.transfer(0, 2, SHOP, 12345));
    assert!(chain.refuses(&wrong_ed).contains("not authorized"));
    let mut ordinary = Chain::new(protected());
    for _ in 0..5 {
        ordinary.block(MINUTE, vec![]);
    }
    let original = ordinary.transfer(0, 1, SHOP, 12345);
    let wrapped = owner.sign(&original);
    ordinary.refuses(&wrapped);
    ordinary.block(SECOND, vec![original]);
    assert!(chain.refuses(&wrapped).contains("network"));
    chain.block(SECOND, vec![signed.clone()]);
    assert_eq!(chain.account(SHOP).balance, 12345);
    assert!(chain.refuses(&signed).contains("nonce"));
    chain.engine.audit().unwrap();
}

#[test]
fn registration_binds_the_pair_before_reveal_and_restart_keeps_it_mandatory() {
    let mut sponsor = Cosigner::new();
    let mut alice = Cosigner::new();
    let genesis = laboratory(&sponsor.pin);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.db");
    let mut node = Node::start(&path, NodeOptions::default(), &genesis);
    for _ in 0..5 {
        node.block(MINUTE, vec![]);
    }
    let network = node.network.clone();
    let setup = standard(&network, REGISTRATION);
    let base = commitment(&network, REGISTRATION, "alice", Some(&setup));
    let bound = pqc::registration_commitment(
        &pos::hex32(&base).unwrap(),
        &hex::decode(&alice.pin).unwrap().try_into().unwrap(),
    );
    let inner = sponsor_tx(
        &network,
        &node.account(0),
        REGISTRATION,
        &bound,
        node.elapsed,
        3600,
    );
    assert_ne!(node.check(&inner).code, 0);
    let paid = sponsor.sign(&inner);
    assert_eq!(node.check(&paid).code, 0);
    node.block(SECOND, vec![paid]);
    node.block(SECOND, vec![]);
    let reveal = register_tx(&network, REGISTRATION, "alice", &setup);
    assert_ne!(node.check(&reveal).code, 0);
    node.refuses_the_swapped_set(&sponsor.sign(&reveal));
    let registration = alice.sign(&reveal);
    assert_eq!(node.check(&registration).code, 0);
    node.block(SECOND, vec![registration]);
    let id = GENESIS_ACCOUNTS;
    let pay = sponsor.sign(&node.transfer(0, 1, id, 100_000));
    node.block(SECOND, vec![pay]);
    let (height, root) = node.app.head().unwrap().unwrap();
    node.app.snapshot().unwrap();
    drop(node.app);
    node.app = App::open(&path).unwrap();
    assert_eq!(node.app.head().unwrap().unwrap(), (height, root));
    let spend = node.transfer(id, SPEND, SHOP, 1000);
    assert_ne!(node.check(&spend).code, 0);
    assert!(!node.accepts(SECOND, vec![spend.clone()]));
    let payment = alice.sign(&spend);
    assert_eq!(node.check(&payment).code, 0);
    assert_eq!(
        node.prepare(SECOND, &[spend, payment.clone()]),
        vec![payment.clone()]
    );
    node.block(SECOND, vec![payment]);
    assert_eq!(node.account(SHOP).balance, 1000);
    let mut next = Cosigner::new();
    let expires = node.elapsed + 300 * SECOND;
    let epoch = node.account(id).auth_epoch;
    let nonce = node.account(id).nonce;
    let operation = next.rotate(&network, id, &alice.pin);
    let root = |op| first_root(&network, id, SPEND, &[SPEND, SHEET], op, expires);
    let mut bad = operation.clone();
    let mut proof = STANDARD.decode(bad["proof"].as_str().unwrap()).unwrap();
    proof[pqc::TRAILER - 1] ^= 1;
    bad["proof"] = STANDARD.encode(proof).into();
    assert_ne!(node.check(&alice.sign(&root(bad))).code, 0);
    let recover_only = first_root(
        &network,
        id,
        SHEET,
        &[SHEET, PHRASE],
        operation.clone(),
        expires,
    );
    assert_ne!(node.check(&alice.sign(&recover_only)).code, 0);
    let rotate = alice.sign(&root(operation));
    assert_eq!(node.check(&rotate).code, 0);
    node.block(SECOND, vec![rotate.clone()]);
    assert_ne!(node.check(&rotate).code, 0);
    assert_eq!(node.account(id).auth_epoch, epoch + 1);
    assert_eq!(node.account(id).nonce, nonce + 1);
    assert_eq!(node.security(id).unwrap().version, 2);
    check_witnessed_view(&node, id, &next.pin);
    assert_eq!(
        served(&node.app, id, &pqc::key(id)).unwrap(),
        serde_json::to_vec(&next.pin).unwrap()
    );
    let freeze = guard_tx(
        &network,
        id,
        SHEET,
        security::FREEZE,
        json!({"freezes": "0", "version": "2", "expires_elapsed_micros": expires.to_string()}),
    );
    assert_ne!(node.check(&freeze).code, 0);
    assert_ne!(node.check(&alice.sign(&freeze)).code, 0);
    let frozen = next.sign(&freeze);
    assert_eq!(node.check(&frozen).code, 0);
    node.block(SECOND, vec![frozen]);
    node.app.snapshot().unwrap();
    drop(node);
    let report = recount_report(&path);
    assert_eq!(report["pqc_lab_v1"], true);
    assert_eq!(report["accounts"], (GENESIS_ACCOUNTS + 1).to_string());
}

/// Certify the node's actual root with the fixture validators. Exercise the
/// installed WASM verifier and witness policy on this precise account proof.
fn check_witnessed_view(node: &Node, id: u64, pin: &str) {
    use tendermint::{AppHash, Hash, PublicKey, Signature, Time, Vote, block, validator};
    let view = query(
        &node.app,
        "/v4/state",
        &json!({"ids":[id.to_string()], "include_security":true}),
    );
    let power = node.genesis.profile.genesis_power();
    let set = validator::Set::without_proposer(
        (101..=104)
            .map(|seed| {
                validator::Info::new(
                    PublicKey::from_raw_ed25519(key(seed).verifying_key().as_bytes()).unwrap(),
                    power.try_into().unwrap(),
                )
            })
            .collect(),
    );
    let validators = set.validators();
    let genesis = node.genesis.ledger.genesis_time_micros;
    let micros = genesis + (node.elapsed + SECOND) as i64;
    let time = Time::from_unix_timestamp(micros / 1_000_000, 0).unwrap();
    let height = ((node.height + 1) as u64).try_into().unwrap();
    let header = block::Header {
        version: block::header::Version { block: 11, app: 4 },
        chain_id: node.genesis.ledger.chain_id.parse().unwrap(),
        height,
        time,
        last_block_id: None,
        last_commit_hash: None,
        data_hash: None,
        validators_hash: set.hash(),
        next_validators_hash: set.hash(),
        consensus_hash: Hash::Sha256([4; 32]),
        app_hash: AppHash::try_from(hex::decode(view["root"].as_str().unwrap()).unwrap()).unwrap(),
        last_results_hash: None,
        evidence_hash: None,
        proposer_address: validators[0].address,
    };
    let block_id = block::Id {
        hash: header.hash(),
        part_set_header: block::parts::Header::new(1, Hash::Sha256([9; 32])).unwrap(),
    };
    let signatures = validators
        .iter()
        .enumerate()
        .map(|(index, validator)| {
            let signer = (101..=104)
                .map(key)
                .find(|s| s.verifying_key().as_bytes().as_slice() == validator.pub_key.to_bytes())
                .unwrap();
            let vote = Vote {
                vote_type: tendermint::vote::Type::Precommit,
                height,
                round: 0u8.into(),
                block_id: Some(block_id),
                timestamp: Some(time),
                validator_address: validator.address,
                validator_index: index.try_into().unwrap(),
                signature: None,
                extension: vec![],
                extension_signature: None,
            };
            let bytes = vote.into_signable_vec(header.chain_id.clone());
            block::CommitSig::BlockIdFlagCommit {
                validator_address: validator.address,
                timestamp: time,
                signature: Signature::new(signer.sign(&bytes).to_bytes()).unwrap(),
            }
        })
        .collect();
    let commit = block::Commit {
        height,
        round: 0u8.into(),
        block_id,
        signatures,
    };
    let light = json!({"signed_header":{"header":header,"commit":commit},"validators":validators,"next_validators":validators});
    let trust = json!({"chain_id":header.chain_id,"network_id":node.network,"app_version":"4",
        "genesis_time_micros":genesis.to_string(),"trusting_period_seconds":"604800","unbonding_period_seconds":"1209600",
        "initial_validators":validators,"checkpoint":{"height":height.to_string(),"time_micros":micros.to_string(),
            "block_hash":header.hash().to_string().to_lowercase(),"block":light}});
    let proof = json!({"height":view["height"],"entries":view["entries"],"light_block":light});
    let input = json!({"trust":trust,"proof":proof,"id":id.to_string(),"key":hex::encode(pqc::key(id)),"pin":pin,"now":micros/1000});
    let mut child = Command::new("node").current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--input-type=module","-e",r#"
          import assert from 'node:assert/strict';
          import { text } from 'node:stream/consumers';
          import * as verifier from '../client-v4/proof-verifier.mjs';
          import { createPqLightClient, generatePqKeys, pqPin, signPqCheckpoint } from '../client-v4/pqc-lab.mjs';
          const {trust,proof,id,key,pin,now} = JSON.parse(await text(process.stdin));
          const keys = generatePqKeys(), witness = pqPin(keys);
          const target = { ...trust.checkpoint, network_id: trust.network_id, chain_id: trust.chain_id };
          const signed = signPqCheckpoint(target, keys, witness);
          const client = createPqLightClient({trust, verifier, now:()=>now, fetchBlock:async()=>proof.light_block,
              witnessPins:[witness], fetchAttestations:async()=>[signed]});
          assert.equal((await client.verifyPqAccount(proof,id)).pqPin,pin);
          const omitted = { ...proof, entries: proof.entries.filter(e=>e.key_hex!==key) };
          await assert.rejects(client.verifyPqAccount(omitted,id), /Missing PQ account pin/);
          proof.entries.find(e=>e.key_hex===key).value_b64=Buffer.from(JSON.stringify('ff'.repeat(64))).toString('base64');
          await assert.rejects(client.verifyPqAccount(proof,id));
        "#]).stdin(Stdio::piped()).spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
    assert!(child.wait().unwrap().success());
}
