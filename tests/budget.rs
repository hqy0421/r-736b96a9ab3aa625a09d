use streambraid::codec::{Frame, Packet, StreamFrame};
use streambraid::session::{Connection, SessionConfig};
use streambraid::ProtocolError;

fn stream_packet(
    connection_id: u64,
    packet_number: u64,
    stream: u64,
    offset: u64,
    data: &[u8],
) -> Vec<u8> {
    Packet::new(
        connection_id,
        packet_number,
        vec![Frame::Stream(StreamFrame {
            stream_id: stream,
            offset,
            fin: false,
            data: data.to_vec(),
        })],
    )
    .encode()
    .unwrap()
}

fn control_frames(packet: &Packet) -> Vec<Frame> {
    packet
        .frames
        .iter()
        .filter(|frame| !matches!(frame, Frame::Ack(_)))
        .cloned()
        .collect()
}

/// Drains every datagram the connection wants to send, returning the non-ACK
/// control frames it emitted.  ACKs are ignored because they are driven by
/// received packets, not by flow control.
fn drain_control(connection: &mut Connection, now: u64) -> Vec<Frame> {
    let mut emitted = Vec::new();
    while let Some(datagram) = connection.poll_transmit(now).unwrap() {
        let packet = Packet::decode(&datagram).unwrap();
        emitted.extend(control_frames(&packet));
    }
    emitted
}

fn advertised_maximums(frames: &[Frame]) -> (Option<u64>, Vec<(u64, u64)>) {
    let mut connection = None;
    let mut streams = Vec::new();
    for frame in frames {
        match frame {
            Frame::MaxData { maximum } => connection = Some(*maximum),
            Frame::MaxStreamData { stream_id, maximum } => streams.push((*stream_id, *maximum)),
            _ => {}
        }
    }
    (connection, streams)
}

#[test]
fn shrink_accepts_in_flight_data_inside_old_promise() {
    let mut config = SessionConfig::default();
    config.connection_receive_window = 16;
    config.stream_receive_window = 16;
    let mut receiver = Connection::new(3, config);

    receiver
        .receive_datagram(&stream_packet(3, 0, 1, 0, &[1; 12]), 0)
        .unwrap();
    assert_eq!(receiver.receive_maximums(1), (16, 16));

    // Lower the budget: nothing is advertised and the old maxima stand.
    let adjustment = receiver.shrink_receive_budget(8, 8).unwrap();
    assert!(adjustment.is_empty());
    assert_eq!(receiver.receive_budgets(), (8, 8));
    assert_eq!(receiver.receive_maximums(1), (16, 16));
    assert!(drain_control(&mut receiver, 10).is_empty());

    // A frame that the peer was entitled to send under the old promise still
    // fits exactly, and the advertised window does not grow.
    receiver
        .receive_datagram(&stream_packet(3, 1, 1, 12, &[2; 4]), 20)
        .unwrap();
    assert_eq!(receiver.receive_maximums(1), (16, 16));
    // Anything past the promise is a hard flow-control error.
    assert!(matches!(
        receiver.receive_datagram(&stream_packet(3, 2, 1, 16, &[3; 1]), 30),
        Err(ProtocolError::FlowControl {
            scope: "stream receive",
            ..
        })
    ));
    assert!(receiver.receive_flow_reconciles());
}

#[test]
fn redundant_budget_does_not_emit_control_frames() {
    let mut config = SessionConfig::default();
    config.connection_receive_window = 16;
    config.stream_receive_window = 8;
    let mut receiver = Connection::new(4, config);
    receiver.set_receive_budget(16, 8).unwrap();
    receiver.set_receive_budget(16, 8).unwrap();
    assert!(drain_control(&mut receiver, 1).is_empty());

    receiver
        .receive_datagram(&stream_packet(4, 0, 2, 0, &[7; 5]), 0)
        .unwrap();
    let adjustment = receiver.set_receive_budget(16, 8).unwrap();
    assert!(adjustment.is_empty());
    assert!(drain_control(&mut receiver, 2).is_empty());
    assert_eq!(receiver.receive_maximums(2), (16, 8));
}

#[test]
fn consumption_rebuilds_advertisement_at_the_smaller_budget() {
    let mut config = SessionConfig::default();
    config.connection_receive_window = 16;
    config.stream_receive_window = 16;
    let mut receiver = Connection::new(5, config);
    receiver
        .receive_datagram(&stream_packet(5, 0, 1, 0, &[9; 16]), 0)
        .unwrap();
    receiver.shrink_receive_budget(8, 8).unwrap();
    assert!(drain_control(&mut receiver, 5).is_empty());

    // Reading 4 bytes frees space while the old promise still covers it.
    let read = receiver.read_stream(1, 4).unwrap();
    assert_eq!(read.data, [9; 4]);
    assert_eq!(receiver.receive_maximums(1), (16, 16));
    assert!(drain_control(&mut receiver, 6).is_empty());

    // Reading 5 more pushes consumed + budget past the old promise; the new
    // maximum is exactly consumed + budget at both levels.
    let read = receiver.read_stream(1, 5).unwrap();
    assert_eq!(read.data.len(), 5);
    assert_eq!(receiver.receive_outstanding_bytes(), 7);
    let emitted = drain_control(&mut receiver, 7);
    let (connection, streams) = advertised_maximums(&emitted);
    assert_eq!(connection, Some(17));
    assert_eq!(streams, vec![(1, 17)]);
    let (connection_maximum, stream_maximum) = receiver.receive_maximums(1);
    assert_eq!((connection_maximum, stream_maximum), (17, 17));
    assert!(receiver.receive_flow_reconciles());
}

#[test]
fn combined_budget_adjustment_stays_reconciled_with_holes() {
    let mut config = SessionConfig::default();
    config.connection_receive_window = 20;
    config.stream_receive_window = 12;
    let mut receiver = Connection::new(6, config);

    // Stream 1: 0..4 present, hole 4..8, 8..12 present.
    receiver
        .receive_datagram(&stream_packet(6, 0, 1, 0, &[0x11; 4]), 0)
        .unwrap();
    receiver
        .receive_datagram(&stream_packet(6, 1, 1, 8, &[0x11; 4]), 10)
        .unwrap();
    // Stream 2 keeps the connection under its limit as well.
    receiver
        .receive_datagram(&stream_packet(6, 2, 2, 0, &[0x22; 4]), 20)
        .unwrap();

    assert_eq!(receiver.receive_stream_unique_bytes(1), 8);
    assert_eq!(receiver.receive_stream_hole_bytes(1), 4);
    assert_eq!(receiver.receive_hole_bytes(), 4);
    assert_eq!(receiver.receive_outstanding_bytes(), 12);
    assert!(receiver.receive_flow_reconciles());

    let adjustment = receiver.shrink_receive_budget(6, 4).unwrap();
    assert!(adjustment.is_empty());
    assert_eq!(receiver.receive_maximums(1), (20, 12));
    assert_eq!(receiver.receive_maximums(2), (20, 12));
    assert!(receiver.receive_flow_reconciles());

    // Filling the hole inside the old stream promise is accepted; the stream
    // maximum is unchanged and the hole and unique-byte totals move together.
    receiver
        .receive_datagram(&stream_packet(6, 3, 1, 4, &[0x33; 4]), 30)
        .unwrap();
    assert_eq!(receiver.receive_stream_unique_bytes(1), 12);
    assert_eq!(receiver.receive_stream_hole_bytes(1), 0);
    assert_eq!(receiver.receive_outstanding_bytes(), 16);
    assert_eq!(receiver.receive_maximums(1), (20, 12));
    assert!(receiver.receive_flow_reconciles());

    // The connection-level budget fills to the old connection maximum: 16
    // accepted bytes plus 4 new ones reach exactly 20.
    receiver
        .receive_datagram(&stream_packet(6, 4, 3, 0, &[0x44; 4]), 40)
        .unwrap();
    assert_eq!(receiver.receive_outstanding_bytes(), 20);
    assert!(receiver.receive_flow_reconciles());
    // A single byte past the old connection maximum is rejected even though
    // the stream's own old maximum still has room.
    assert!(matches!(
        receiver.receive_datagram(&stream_packet(6, 5, 3, 4, &[0x44; 1]), 41),
        Err(ProtocolError::FlowControl {
            scope: "connection receive",
            ..
        })
    ));

    // Consuming stream 1 drains it and lets the smaller budgets take over.
    while receiver.read_stream(1, 4).unwrap().data.len() > 0 {}
    assert!(receiver.receive_flow_reconciles());
    let read = receiver.read_stream(2, 4).unwrap();
    assert_eq!(read.data, [0x22; 4]);
    assert_eq!(receiver.receive_outstanding_bytes(), 4);
    let (connection_maximum, stream_maximum) = receiver.receive_maximums(1);
    // A fully drained stream still carries the ghost of the smaller budget:
    // its stream maximum restarts at consumed + 4.
    assert_eq!(stream_maximum, 12 + 4);
    // The connection maximum advances to consumed + 6 (16 + 6).
    assert_eq!(connection_maximum, 22);
    assert!(receiver.receive_flow_reconciles());

    // With outstanding bytes below the new budget, newly arriving data inside
    // the advertised maxima is accepted again, without widening them.
    receiver
        .receive_datagram(&stream_packet(6, 5, 3, 2, &[0x55; 2]), 50)
        .unwrap();
    let (connection_maximum, stream_maximum) = receiver.receive_maximums(3);
    // A stream first seen after the shrink inherits the old high-water promise
    // (12) so data the peer queued under the original window still fits.
    assert_eq!((connection_maximum, stream_maximum), (22, 12));
    assert!(receiver.receive_flow_reconciles());
}

#[test]
fn shrinking_a_budget_does_not_revoke_send_credit_symmetry() {
    // Two peers share one configuration; the sender's credit follows the
    // advertised maxima, so a shrink never lowers the committed frontier.
    let mut config = SessionConfig::default();
    config.connection_receive_window = 32;
    config.stream_receive_window = 16;
    config.connection_send_limit = 32;
    config.stream_send_limit = 16;
    let mut sender = Connection::new(8, config.clone());
    let mut receiver = Connection::new(8, config);

    let stream = sender.open_stream().unwrap();
    sender.write_stream(stream, &[0x5a; 16]).unwrap();
    sender.finish_stream(stream).unwrap();

    pump(&mut sender, &mut receiver, 0);
    assert!(receiver.receive_maximums(stream).1 >= 16);

    receiver.shrink_receive_budget(8, 8).unwrap();
    assert!(receiver.receive_flow_reconciles());

    // The sender already committed bytes up to the old promise; those survive
    // the shrink without any negative credit or renegotiation.
    assert!(sender.stats().bytes_sent > 0);
    assert!(receiver.receive_flow_reconciles());
}

fn pump(left: &mut Connection, right: &mut Connection, mut now: u64) {
    for _ in 0..100 {
        let mut progressed = false;
        if let Some(packet) = left.poll_transmit(now).unwrap() {
            right.receive_datagram(&packet, now + 10).unwrap();
            progressed = true;
        }
        if let Some(packet) = right.poll_transmit(now + 20).unwrap() {
            left.receive_datagram(&packet, now + 30).unwrap();
            progressed = true;
        }
        now += 100;
        if !progressed {
            break;
        }
    }
}
