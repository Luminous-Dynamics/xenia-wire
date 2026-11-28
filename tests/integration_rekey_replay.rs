// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for the per-key-epoch replay-state fix
//! (issue #5, SPEC draft-02r1 §5.3).
//!
//! Before the fix, the reference implementation keyed replay state
//! by `(source_id, pld_type)` only. On rekey the sender counter
//! resets to `0`, so a receiver whose `highest` had advanced far
//! under the old key would reject the low-sequence new-key traffic.
//! These tests prove that doesn't happen anymore — and that replay
//! protection during the grace period still works.

#![cfg(feature = "reference-frame")]

use std::time::Duration;

use xenia_wire::{Frame, Session, WireError, open_frame, seal_frame};

fn sample_frame(id: u64) -> Frame {
    Frame {
        frame_id: id,
        timestamp_ms: id.wrapping_mul(10),
        payload: vec![(id & 0xFF) as u8; 64],
    }
}

/// K1 -> K2 -> K1 after the grace window must not recreate the old
/// effective AEAD key, even though the wire nonce bytes repeat.
#[test]
fn historical_key_reactivation_after_grace_uses_a_new_traffic_key() {
    let grace = Duration::from_millis(10);
    let key_one = [0x44; 32];
    let key_two = [0x55; 32];
    let mut sender = Session::with_source_id([0x91; 8], 0xA4).with_rekey_grace(grace);
    let mut receiver = Session::with_source_id([0x91; 8], 0xA4).with_rekey_grace(grace);

    sender.install_key(key_one).expect("initial sender key").expect("test key installation");
    receiver.install_key(key_one).expect("initial receiver key").expect("test key installation");
    let old_k1_envelope = seal_frame(&sample_frame(0), &mut sender).unwrap();

    sender.install_key(key_two).expect("sender K2").expect("test key installation");
    receiver.install_key(key_two).expect("receiver K2").expect("test key installation");
    std::thread::sleep(Duration::from_millis(20));
    sender.tick();
    receiver.tick();

    // K1 is no longer retained as a previous key. Reinstalling it is a new
    // generation, not a return to the first K1 traffic key.
    sender.install_key(key_one).expect("sender K1 reactivation").expect("test key installation");
    receiver.install_key(key_one).expect("receiver K1 reactivation").expect("test key installation");
    let new_k1_envelope = seal_frame(&sample_frame(1), &mut sender).unwrap();

    // The existing wire nonce layout and reset counter produce the same nonce
    // bytes. The generation-specific AEAD key is what prevents pair reuse.
    assert_eq!(&old_k1_envelope[..12], &new_k1_envelope[..12]);
    assert!(open_frame(&new_k1_envelope, &mut receiver).is_ok());
    assert!(matches!(
        open_frame(&old_k1_envelope, &mut receiver),
        Err(WireError::OpenFailed)
    ));
}

/// K1 -> K2 -> K1 after the grace window must not recreate the old
/// effective AEAD key, even though the wire nonce bytes repeat.
#[test]
fn historical_key_reactivation_after_grace_uses_a_new_traffic_key() {
    let grace = Duration::from_millis(10);
    let key_one = [0x44; 32];
    let key_two = [0x55; 32];
    let mut sender = Session::with_source_id([0x91; 8], 0xA4).with_rekey_grace(grace);
    let mut receiver = Session::with_source_id([0x91; 8], 0xA4).with_rekey_grace(grace);

    sender.install_key(key_one).expect("initial sender key");
    receiver.install_key(key_one).expect("initial receiver key");
    let old_k1_envelope = seal_frame(&sample_frame(0), &mut sender).unwrap();

    sender.install_key(key_two).expect("sender K2");
    receiver.install_key(key_two).expect("receiver K2");
    std::thread::sleep(Duration::from_millis(20));
    sender.tick();
    receiver.tick();

    sender.install_key(key_one).expect("sender K1 reactivation");
    receiver.install_key(key_one).expect("receiver K1 reactivation");
    let new_k1_envelope = seal_frame(&sample_frame(1), &mut sender).unwrap();

    // The nonce bytes repeat, but the generation-specific AEAD key does not.
    assert_eq!(&old_k1_envelope[..12], &new_k1_envelope[..12]);
    assert!(open_frame(&new_k1_envelope, &mut receiver).is_ok());
    assert!(matches!(
        open_frame(&old_k1_envelope, &mut receiver),
        Err(WireError::OpenFailed)
    ));
}

/// The primary regression: advance `highest` far under the old key,
/// then rekey. The new-key sender starts at seq=0 and the receiver
/// MUST accept all of it — the old key's replay state is no longer
/// on the path.
#[test]
fn rekey_with_high_old_sequence_does_not_false_reject_new_stream() {
    let mut sender = Session::with_source_id([0x11; 8], 0xAA);
    let mut receiver = Session::with_source_id([0x11; 8], 0xAA);
    sender.install_key([0x33; 32]);
    receiver.install_key([0x33; 32]);

    // Seal 1_000 frames under the initial key. Receiver's replay
    // state advances to highest=999 for the FRAME stream under
    // epoch 0.
    for i in 0..1000 {
        let sealed = seal_frame(&sample_frame(i), &mut sender).unwrap();
        assert!(open_frame(&sealed, &mut receiver).is_ok(), "seq {i}");
    }

    // Rekey both sides. Sender resets nonce_counter to 0; epoch
    // advances 0 → 1.
    let new_key = [0x55; 32];
    sender.install_key(new_key).expect("test key installation").expect("test key installation");
    receiver.install_key(new_key).expect("test key installation").expect("test key installation");
    // Now seal 200 frames under the new key starting at seq=0.
    // Before the fix, all of these would have been rejected by the
    // receiver's stale replay state (highest=999, delta > 64).
    for i in 0..200 {
        let sealed = seal_frame(&sample_frame(i), &mut sender).unwrap();
        let opened = open_frame(&sealed, &mut receiver);
        assert!(
            opened.is_ok(),
            "new-key frame {i} must open after rekey; got {opened:?}",
        );
    }
}

/// Replay under the old key during the grace period is still
/// rejected — the old-epoch replay window remembers its own
/// history.
#[test]
fn replay_under_prev_key_during_grace_is_rejected() {
    let mut sender = Session::with_source_id([0x22; 8], 0xBB);
    let mut receiver = Session::with_source_id([0x22; 8], 0xBB);
    sender.install_key([0x44; 32]);
    receiver.install_key([0x44; 32]);

    // Seal + deliver one envelope under the initial key.
    let sealed_old = seal_frame(&sample_frame(0), &mut sender).unwrap();
    assert!(open_frame(&sealed_old, &mut receiver).is_ok());

    // Sender rekeys but holds onto the old sealed envelope. Receiver
    // rekeys too. During the grace window the receiver still has
    // the old key available, so the old envelope *could* decrypt —
    // but replay protection must still catch it as a duplicate.
    sender.install_key([0x77; 32]);
    receiver.install_key([0x77; 32]);

    // Replay the old envelope. Must reject.
    let replay_result = open_frame(&sealed_old, &mut receiver);
    assert!(
        matches!(replay_result, Err(WireError::OpenFailed)),
        "old-key replay during grace must be rejected; got {replay_result:?}",
    );
}

/// A legitimate in-flight envelope sealed BEFORE rekey but arriving
/// AFTER rekey (e.g. network reorder) still opens correctly under
/// the previous key during the grace window.
#[test]
fn in_flight_old_key_envelope_opens_after_rekey() {
    let mut sender = Session::with_source_id([0x33; 8], 0xCC);
    let mut receiver = Session::with_source_id([0x33; 8], 0xCC);
    sender.install_key([0x88; 32]);
    receiver.install_key([0x88; 32]);

    // Sender seals a frame under the initial key — but we hold it
    // instead of delivering immediately (simulating in-flight).
    let in_flight = seal_frame(&sample_frame(0), &mut sender).unwrap();

    // Rekey both sides. New-key traffic can now start.
    sender.install_key([0x99; 32]);
    receiver.install_key([0x99; 32]);
    let new_key_frame = seal_frame(&sample_frame(1), &mut sender).unwrap();

    // Now deliver both — in-flight old-key first, then new-key.
    // Both must succeed.
    let old = open_frame(&in_flight, &mut receiver);
    let new = open_frame(&new_key_frame, &mut receiver);
    assert!(
        old.is_ok(),
        "in-flight old-key frame must open; got {old:?}"
    );
    assert!(new.is_ok(), "new-key frame must open; got {new:?}");
}

/// After the previous key's grace period expires, its replay window
/// entries are reclaimed on `tick()`. An envelope that could have
/// verified under the old key no longer even AEAD-verifies (key gone),
/// so the old-epoch replay state is pure memory overhead and is
/// correctly dropped.
#[test]
fn tick_reclaims_old_epoch_replay_state_after_grace() {
    let mut sender = Session::with_source_id([0x44; 8], 0xDD);
    let mut receiver =
        Session::with_source_id([0x44; 8], 0xDD).with_rekey_grace(Duration::from_millis(10));
    sender.install_key([0xAA; 32]);
    receiver.install_key([0xAA; 32]);

    // Populate the epoch=0 replay window.
    for i in 0..5 {
        let s = seal_frame(&sample_frame(i), &mut sender).unwrap();
        assert!(open_frame(&s, &mut receiver).is_ok());
    }

    // Rekey.
    let new_key = [0xBB; 32];
    sender.install_key(new_key).expect("test key installation").expect("test key installation");
    receiver.install_key(new_key).expect("test key installation").expect("test key installation");
    // Receiver still has both epoch=0 and epoch=1 replay state:
    // epoch=0 retains its pre-rekey history, epoch=1 starts empty
    // (the sample_frame(0) we're about to seal creates it).
    let post_rekey = seal_frame(&sample_frame(0), &mut sender).unwrap();
    assert!(open_frame(&post_rekey, &mut receiver).is_ok());

    // Wait past the grace window, then tick.
    std::thread::sleep(Duration::from_millis(20));
    receiver.tick();

    // We can't directly assert that epoch=0 is gone from the private
    // `replay_window` field without exposing it. But we CAN assert
    // the behaviorally-correct outcome: a fresh sealed envelope at
    // seq=0 under the current key (epoch=1) continues to work. This
    // is a smoke that tick() didn't accidentally nuke active state.
    let post_tick = seal_frame(&sample_frame(1), &mut sender).unwrap();
    assert!(open_frame(&post_tick, &mut receiver).is_ok());
}

/// Extended variant of the primary regression at a stress scale:
/// ten rekeys in sequence, each advancing `highest` far under its
/// own epoch, all new-key streams continue to open cleanly.
#[test]
fn ten_rekeys_with_high_sequences_all_succeed() {
    let mut sender = Session::with_source_id([0x55; 8], 0xEE);
    let mut receiver = Session::with_source_id([0x55; 8], 0xEE);
    let mut key = [0x00; 32];
    key[0] = 1;
    sender.install_key(key).expect("test key installation").expect("test key installation");
    receiver.install_key(key).expect("test key installation").expect("test key installation");
    for rekey in 0..10 {
        // 500 frames per epoch.
        for i in 0..500 {
            let s = seal_frame(&sample_frame(i), &mut sender).unwrap();
            assert!(
                open_frame(&s, &mut receiver).is_ok(),
                "rekey {rekey} seq {i}",
            );
        }
        key[0] = (rekey + 2) as u8; // new key each time
        sender.install_key(key).expect("test key installation").expect("test key installation");
        receiver.install_key(key).expect("test key installation").expect("test key installation");
    }
}

/// Regression test for a real incident: a long-running session's
/// `current_key_epoch` (originally `u8`) wrapped at rekey #256 and
/// collided with stale replay-window state from session start,
/// permanently rejecting every subsequent envelope. This drives past
/// 300 rekeys at a realistic fast cadence (short grace vs. rapid
/// rekeying, `tick()` called every cycle exactly like a real send
/// loop would) and asserts every single frame keeps opening --
/// before the fix this would freeze solid at rekey 257.
#[test]
fn rekey_past_256_epochs_with_tick_never_stalls() {
    let grace = Duration::from_millis(2);
    let mut sender = Session::with_source_id([0x66; 8], 0x01).with_rekey_grace(grace);
    let mut receiver = Session::with_source_id([0x66; 8], 0x01).with_rekey_grace(grace);
    let mut key = [0u8; 32];
    key[0] = 1;
    sender.install_key(key).expect("test key installation").expect("test key installation");
    receiver.install_key(key).expect("test key installation").expect("test key installation");
    for rekey in 0..300u32 {
        for i in 0..4u64 {
            let s = seal_frame(&sample_frame(i), &mut sender).unwrap();
            let opened = open_frame(&s, &mut receiver);
            assert!(
                opened.is_ok(),
                "rekey {rekey} seq {i} must open (this is exactly the key_epoch=256 \
                 freeze if it regresses); got {opened:?}",
            );
        }
        // Interleave tick() on a cadence that outpaces `grace` so old
        // epochs actually get reclaimed, matching a real send loop
        // (e.g. `xenia-peer`'s main loop calls this once per cycle).
        std::thread::sleep(Duration::from_millis(3));
        sender.tick();
        receiver.tick();

        key[0] = key[0].wrapping_add(1).max(1); // never install an all-zero key
        sender.install_key(key).expect("test key installation").expect("test key installation");
        receiver.install_key(key).expect("test key installation").expect("test key installation");
    }
}

/// Proves the `Vec<PrevKey>` fix's actual correctness improvement over
/// the original single-slot design: rekey twice in quick succession
/// (both well within the grace window) and confirm an envelope sealed
/// under the OLDEST of the two superseded keys still opens. A
/// single-slot `prev_session_key` would have been overwritten by the
/// second rekey, losing the first old key entirely and failing this.
#[test]
fn envelope_from_two_rekeys_back_opens_within_its_own_grace_window() {
    let grace = Duration::from_secs(5); // generous -- both rekeys land well inside it
    let mut sender = Session::with_source_id([0x77; 8], 0x02).with_rekey_grace(grace);
    let mut receiver = Session::with_source_id([0x77; 8], 0x02).with_rekey_grace(grace);
    sender.install_key([0x11; 32]);
    receiver.install_key([0x11; 32]);

    // Seal one envelope under the very first key, then hold it
    // in-flight through two subsequent rekeys.
    let oldest_in_flight = seal_frame(&sample_frame(0), &mut sender).unwrap();

    sender.install_key([0x22; 32]);
    receiver.install_key([0x22; 32]);
    sender.install_key([0x33; 32]);
    receiver.install_key([0x33; 32]);

    // Current key is now 0x33; 0x11 and 0x22 are both still pending
    // previous keys within the grace window.
    let result = open_frame(&oldest_in_flight, &mut receiver);
    assert!(
        result.is_ok(),
        "envelope from two rekeys back must still open within its own grace \
         window (a single prev-key slot would have discarded it); got {result:?}",
    );
}
