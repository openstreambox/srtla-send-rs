//! Stalled-link deselect end-to-end test.
//!
//! Validates the stall-latch lifecycle over a real bond: a black-holed link
//! is pulled from rotation (latch engages), the stream survives on the
//! healthy link, and once the link heals the latch releases only after the
//! rejoin dwell. The release assertion also exercises the duplicate-probe
//! path end-to-end: on a near-zero-RTT veth pair the keepalive-RTT probe is
//! armed only every ~3 s, which is sparser than the staleness window, so the
//! probes' earned SRTLA ACKs are what keep the recovery run's delivery proof
//! continuously fresh enough to complete the dwell.

mod common;

use std::time::{Duration, Instant};

use network_sim::ImpairmentConfig;

/// Lowered staleness ceiling. The latch must engage and the blackhole must
/// end well inside CONN_TIMEOUT (5 s): a timed-out link resets its latch, and
/// the whole point here is observing the latch survive to a warm rejoin.
const STALE_CEILING_MS: &str = "1500";

// A gated link gets 1-in-100 DATA probes; the receiver ACKs in batches of ten.
// Twenty probes/s keeps earned proof fresh (~500 ms) throughout the rejoin dwell.
const PACKETS_PER_SECOND: u32 = 2000;

#[test]
fn test_stall_gate_latches_and_rejoins_after_dwell() {
    if common::skip_without_impairment_deps() {
        return;
    }

    // At these rates over two near-zero-RTT veths a link's backlog can peak
    // below the default stall minimum of 32, so the default would make the
    // silence pull depend on timing.
    let mut stack = common::start_stack_with_log_filter(
        "stall",
        2,
        &[
            "--stall-ack-stale-ms",
            STALE_CEILING_MS,
            "--stall-min-in-flight",
            "8",
        ],
        "info,srtla_core::connection=debug,srtla_core::connection::batch_send=info,\
         srtla_core::connection::congestion=info",
    )
    .expect("start stack");
    common::wait_until_ready(&stack);

    // Continuous load throughout: selection (which drives the latch) runs per
    // routed packet, and the black-holed link must accumulate the in-flight
    // backlog the stall signal requires. The stall logic is meant for Live
    // links, and the RTT probes that end Warming need traffic, so the load
    // keeps running until both links have left Warming.
    common::inject_stream(&stack, PACKETS_PER_SECOND, Duration::from_secs(2))
        .expect("warmup stream");
    let live_deadline = Instant::now() + Duration::from_secs(10);
    while stack.wait_for_live_links(Duration::ZERO).is_err() {
        assert!(
            Instant::now() < live_deadline,
            "links never left the Warming phase"
        );
        common::inject_stream(&stack, PACKETS_PER_SECOND, Duration::from_millis(500))
            .expect("warming stream");
    }

    // Black out both directions, as a real outage does. Shaping only the
    // sender's egress would still deliver the receiver's SRT ACKs on link 0.
    stack
        .impair_link_both_ways(
            0,
            ImpairmentConfig {
                loss_percent: Some(100.0),
                ..Default::default()
            },
        )
        .expect("blackhole link 0");

    // Latch expected after ~1.5 s of proof staleness; 3 s of load leaves
    // margin while keeping the blackhole shorter than CONN_TIMEOUT.
    common::inject_stream(&stack, PACKETS_PER_SECOND, Duration::from_secs(3))
        .expect("stream during blackhole");

    // A default config clears the shaping on both ends.
    stack
        .impair_link_both_ways(0, ImpairmentConfig::default())
        .expect("restore link 0");

    // Rejoin dwell is 2x the effective staleness window (at most 3 s), or 1x
    // for a latch that grew out of a silence or proof pull. Keep the
    // stream up so duplicate probes earn the gated link continuous ACK proof.
    common::inject_stream(&stack, PACKETS_PER_SECOND, Duration::from_secs(8))
        .expect("stream through recovery");

    let output = stack.stop();
    common::dump_output(&output);

    // Tracing logs go to stdout; panic messages go to stderr.
    let stdout: String = output.srtla_send_stdout.join("\n");
    let stderr: String = output.srtla_send_stderr.join("\n");
    assert!(
        stdout.contains("silence pull engaged"),
        "black-holed link never hit the fast silence pull"
    );
    assert!(
        stdout.contains("stall latch engaged"),
        "black-holed link never engaged the stall latch"
    );
    assert!(
        stdout.contains("stall latch released after sustained proof"),
        "healed link never completed the rejoin dwell (is duplicate probing delivering proof?)"
    );
    assert!(
        !stdout.contains("PANIC")
            && !stdout.contains("panic")
            && !stderr.contains("PANIC")
            && !stderr.contains("panic"),
        "srtla_send panicked during the stall-gate lifecycle"
    );
}
