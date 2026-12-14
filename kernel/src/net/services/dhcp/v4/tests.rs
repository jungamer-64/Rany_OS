// ============================================================================
// kernel/src/net/services/dhcp/v4/tests.rs - サービス / DHCP / v4 / テスト
// ============================================================================

use super::*;

use crate::net::l3::ipv4::Ipv4Address;
#[cfg(test)]
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

fn response_payload(bytes: &[u8]) -> kernel_api::resource::net::PacketPayload {
    super::state_machine::dhcpv4_generated_payload(bytes).expect("DHCP test payload")
}

fn dhcp_options_contain(opts_with_cookie: &[u8], target: DhcpOption) -> bool {
    let mut i = if opts_with_cookie.starts_with(&DHCP_MAGIC_COOKIE) {
        4
    } else {
        0
    };
    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
    while i < opts_with_cookie.len() {
        let code = opts_with_cookie[i];
        if code == DhcpOption::End as u8 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= opts_with_cookie.len() {
            break;
        }
        let len = opts_with_cookie[i + 1] as usize;
        if code == target as u8 {
            return true;
        }
        i = i.saturating_add(2 + len);
    }
    false
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_request_renewal_uses_ciaddr_and_omits_serverid_requestedip() {
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );

    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 0, 42]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([192, 168, 0, 1])),
        server_ip: Ipv4Address::new([192, 168, 0, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Renewing;
    }

    let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
    let len = client
        .build_request(&mut buf, 123)
        .expect("build_request failed");

    // ciaddr should be set to the current IP
    assert_eq!(&buf[12..16], lease.ip_address.as_bytes());

    // Options area should NOT include Server Identifier or Requested IP for renewal
    let opts = &buf[DhcpHeader::SIZE..len];
    assert!(!dhcp_options_contain(opts, DhcpOption::ServerIdentifier));
    assert!(!dhcp_options_contain(opts, DhcpOption::RequestedIp));
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_request_requesting_includes_serverid_and_requestedip() {
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );

    let offered = DhcpLease {
        ip_address: Ipv4Address::new([10, 0, 0, 5]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([10, 0, 0, 1])),
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut o = client.offered_lease.lock().unwrap();
        *o = Some(offered);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Requesting;
    }

    let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
    let len = client
        .build_request(&mut buf, 42)
        .expect("build_request failed");
    let opts = &buf[DhcpHeader::SIZE..len];
    assert!(dhcp_options_contain(opts, DhcpOption::ServerIdentifier));
    assert!(dhcp_options_contain(opts, DhcpOption::RequestedIp));
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_discover_reuse_xid_on_retransmit() {
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );

    // Pre-set XID and state to Selecting (retransmit scenario)
    client.xid.store(0x1234_5678, Ordering::SeqCst);
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Selecting;
    }

    let mut buf1 = [0u8; DHCP_MAX_MESSAGE_SIZE];
    let _ = client
        .build_discover(&mut buf1, 10)
        .expect("build_discover failed");
    let xid1 = u32::from_be_bytes(buf1[4..8].try_into().unwrap());
    assert_eq!(xid1, 0x1234_5678);

    let mut buf2 = [0u8; DHCP_MAX_MESSAGE_SIZE];
    let _ = client
        .build_discover(&mut buf2, 20)
        .expect("build_discover failed");
    let xid2 = u32::from_be_bytes(buf2[4..8].try_into().unwrap());
    assert_eq!(xid2, 0x1234_5678);
}

#[cfg(feature = "qemu-test-export")]
pub fn test_process_response_chaddr_mismatch() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([1, 2, 3, 4, 5, 6]),
    );
    client.xid.store(0x1234_5678, Ordering::SeqCst);

    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    buf[16..20].copy_from_slice(&[10, 0, 0, 5]); // yiaddr
    buf[20..24].copy_from_slice(&[192, 168, 0, 1]); // siaddr
    // CHADDR does not match client MAC
    buf[28..34].copy_from_slice(&[7, 7, 7, 7, 7, 7]);

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Offer as u8;
    offset += 3;

    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&[192, 168, 0, 1]);
    offset += 6;
    buf[offset] = DhcpOption::End as u8;

    assert!(
        client
            .process_response_payload(response_payload(&buf), 100)
            .is_err()
    );
}

#[cfg(feature = "qemu-test-export")]
pub fn test_process_response_offer_missing_serverid_returns_err() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([1, 2, 3, 4, 5, 6]),
    );
    client.xid.store(0x2222_3333, Ordering::SeqCst);

    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x2222_3333u32.to_be_bytes());
    buf[16..20].copy_from_slice(&[10, 0, 0, 5]); // yiaddr
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Offer as u8;
    offset += 3;

    // No Server Identifier option
    buf[offset] = DhcpOption::End as u8;

    assert!(
        client
            .process_response_payload(response_payload(&buf), 200)
            .is_err()
    );
}

#[cfg(feature = "qemu-test-export")]
pub fn test_process_response_ack_requesting_mismatch() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([8, 8, 8, 8, 8, 8]),
    );
    client.xid.store(0x6666_7777, Ordering::SeqCst);

    // Offered lease does not match incoming ACK server identifier
    let offered = DhcpLease {
        ip_address: Ipv4Address::new([10, 0, 0, 5]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([10, 0, 0, 1])),
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut o = client.offered_lease.lock().unwrap();
        *o = Some(offered);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Requesting;
    }

    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x6666_7777u32.to_be_bytes());
    buf[16..20].copy_from_slice(&[10, 0, 0, 5]); // yiaddr matches offered
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Ack as u8; // ACK comes from different server
    offset += 3;

    // Server Identifier that does NOT match offered.server_ip
    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&[10, 0, 0, 2]);
    offset += 6;
    buf[offset] = DhcpOption::End as u8;

    assert!(
        client
            .process_response_payload(response_payload(&buf), 400)
            .is_err()
    );
}

#[cfg(feature = "qemu-test-export")]
pub fn test_process_response_ack_renewal_success() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([9, 9, 9, 9, 9, 9]),
    );
    client.xid.store(0x9999_aaaa, Ordering::SeqCst);

    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 0, 42]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([192, 168, 0, 1])),
        server_ip: Ipv4Address::new([192, 168, 0, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Renewing;
    }

    // Build ACK matching current lease
    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x9999_aaaau32.to_be_bytes());
    buf[16..20].copy_from_slice(lease.ip_address.as_bytes()); // yiaddr
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Ack as u8;
    offset += 3;

    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(lease.server_ip.as_bytes());
    offset += 6;
    buf[offset] = DhcpOption::End as u8;

    let res = client
        .process_response_payload(response_payload(&buf), 500)
        .expect("ACK should be accepted");
    match res {
        DhcpResponseResult::Ack(l) => {
            assert_eq!(l.lease.ip_address, lease.ip_address);
        }
        _ => panic!("expected Ack"),
    }
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_decline_and_build_release_contents() {
    assert_build_inform_sets_ciaddr_and_message_type();
    assert_process_response_ack_informing_accepts_zero_yiaddr();
    assert_inform_requires_active_lease();
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([1, 2, 3, 4, 5, 6]),
    );
    client.xid.store(0xabab_cdef, Ordering::SeqCst);

    // build_decline
    let mut dbuf = [0u8; 512];
    let declined_ip = Ipv4Address::new([10, 0, 0, 99]);
    let server_ip = Some(Ipv4Address::new([10, 0, 0, 1]));
    let len = client
        .build_decline(&mut dbuf, declined_ip, server_ip, 0)
        .expect("build_decline failed");
    let opts = &dbuf[DhcpHeader::SIZE..len];
    // check MessageType Decline present
    assert!(
        opts.windows(3)
            .any(|w| w[0] == DhcpOption::MessageType as u8
                && w[1] == 1
                && w[2] == DhcpMessageType::Decline as u8)
    );
    // check Requested IP option present
    assert!(
        opts.windows(6)
            .any(|w| w[0] == DhcpOption::RequestedIp as u8
                && w[1] == 4
                && &w[2..6] == declined_ip.as_bytes())
    );
    // check Server Identifier present
    assert!(
        opts.windows(6)
            .any(|w| w[0] == DhcpOption::ServerIdentifier as u8
                && w[1] == 4
                && &w[2..6] == server_ip.unwrap().as_bytes())
    );

    // build_release
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([172, 16, 0, 5]),
        subnet_mask: Ipv4Address::new([255, 255, 0, 0]),
        gateway: None,
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 1200,
        t1: 600,
        t2: 900,
        obtained_at: 0,
    };
    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }

    let mut rbuf = [0u8; 512];
    let rlen = client
        .build_release(&mut rbuf, 0)
        .expect("build_release failed");
    // ciaddr should be set
    assert_eq!(&rbuf[12..16], lease.ip_address.as_bytes());
    let ropts = &rbuf[DhcpHeader::SIZE..rlen];
    assert!(
        ropts
            .windows(3)
            .any(|w| w[0] == DhcpOption::MessageType as u8
                && w[1] == 1
                && w[2] == DhcpMessageType::Release as u8)
    );
    assert!(
        ropts
            .windows(6)
            .any(|w| w[0] == DhcpOption::ServerIdentifier as u8
                && w[1] == 4
                && &w[2..6] == lease.server_ip.as_bytes())
    );
}

#[cfg(feature = "qemu-test-export")]
pub fn test_release_clears_lease_and_sets_last_released() {
    use crate::net::l2::ethernet::MacAddress;

    use crate::net::runtime::manager;
    let runtime = crate::net::runtime::create_runtime().expect("isolated network runtime");
    manager::init_network_manager_in(runtime);
    let if_id =
        manager::register_interface_in(runtime, "dhcp-test", manager::PrimaryPreference::Auto)
            .expect("registered interface");
    manager::set_interface_config_in(
        runtime,
        if_id,
        crate::net::runtime::stack::NetworkConfig::default(),
    )
    .expect("configured interface");
    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Up)
        .expect("operational DHCP interface");
    let client = DhcpClient::new(runtime, if_id, MacAddress::new([5, 5, 5, 5, 5, 5]));
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 10, 10]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: None,
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };
    let publish_lease = |state| {
        *client.lease.lock().unwrap() = Some(lease);
        *client.state.lock().unwrap() = state;
        client.publish_ack(super::DhcpAckResult {
            lease,
            dns_servers: alloc::vec::Vec::new(),
            domain_name: None,
        });
    };
    let configured_address = || {
        manager::get_interface_in(runtime, if_id)
            .expect("manager")
            .expect("interface")
            .config
            .expect("configuration")
            .ipv4
            .address
    };

    publish_lease(DhcpState::Bound);
    assert_eq!(configured_address(), lease.ip_address);
    client.release(None);
    assert!(client.lease().is_none());
    assert_eq!(configured_address(), Ipv4Address::ANY);
    assert_eq!(client.last_released_ip(), Some(lease.ip_address));

    publish_lease(DhcpState::Renewing);
    assert_eq!(configured_address(), lease.ip_address);
    client.xid.store(0x1234_5678, Ordering::SeqCst);
    let mut nak = [0; DhcpHeader::SIZE + 14];
    nak[0] = DhcpOperation::Reply as u8;
    nak[1] = 1;
    nak[2] = 6;
    nak[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    nak[28..34].copy_from_slice(client.mac_address.as_bytes());
    nak[DhcpHeader::SIZE..DhcpHeader::SIZE + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    nak[DhcpHeader::SIZE + 4..DhcpHeader::SIZE + 9].copy_from_slice(&[
        DhcpOption::MessageType as u8,
        1,
        DhcpMessageType::Nak as u8,
        DhcpOption::ServerIdentifier as u8,
        4,
    ]);
    nak[DhcpHeader::SIZE + 9..DhcpHeader::SIZE + 13].copy_from_slice(lease.server_ip.as_bytes());
    nak[DhcpHeader::SIZE + 13] = DhcpOption::End as u8;
    assert!(matches!(
        client.process_response_payload(response_payload(&nak), 1),
        Ok(DhcpResponseResult::Nak)
    ));
    assert_eq!(client.state(), DhcpState::Init);
    assert!(client.lease().is_none());
    assert_eq!(configured_address(), Ipv4Address::ANY);
}

#[cfg(feature = "qemu-test-export")]
pub async fn test_parse_t1_t2_and_timeout_transitions() {
    assert_drive_init_sends_discover_and_enters_selecting().await;
    assert_force_renew_or_restart_paths();
    assert_offer_probe_and_decline_flow().await;
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );
    *client.state.lock().unwrap() = DhcpState::Requesting;
    *client.offered_lease.lock().unwrap() = Some(DhcpLease {
        ip_address: Ipv4Address::new([10, 0, 0, 8]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: None,
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 100,
        t1: 30,
        t2: 60,
        obtained_at: 0,
    });
    client.xid.store(0x1111_2222, Ordering::SeqCst);

    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x1111_2222u32.to_be_bytes());
    buf[16..20].copy_from_slice(&[10, 0, 0, 8]); // yiaddr
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    // Message Type: ACK
    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Ack as u8;
    offset += 3;

    // Server Identifier
    let server_offset = offset + 2;
    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&[10, 0, 0, 1]);
    offset += 6;

    // Lease Time
    buf[offset] = DhcpOption::LeaseTime as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&100u32.to_be_bytes());
    offset += 6;

    // Renewal (T1)
    buf[offset] = 58u8; // RenewalTime
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&30u32.to_be_bytes());
    offset += 6;

    // Rebinding (T2)
    buf[offset] = 59u8; // RebindingTime
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&60u32.to_be_bytes());
    offset += 6;
    buf[offset] = DhcpOption::End as u8;

    let res = client
        .process_response_payload(response_payload(&buf), 0)
        .expect("ACK should be accepted");
    match res {
        DhcpResponseResult::Ack(lease) => {
            assert_eq!(lease.lease.lease_time, 100);
            assert_eq!(lease.lease.t1, 30);
            assert_eq!(lease.lease.t2, 60);

            assert!(client.check_timeout(30, 1).await);
            assert_eq!(client.state(), DhcpState::Renewing);
            let alternate = Ipv4Address::new([10, 0, 0, 2]);
            buf[server_offset..server_offset + 4].copy_from_slice(alternate.as_bytes());
            assert!(
                client
                    .process_response_payload(response_payload(&buf), 59)
                    .is_err()
            );
            assert!(client.check_timeout(60, 1).await);
            assert_eq!(client.state(), DhcpState::Rebinding);
            let mut request = [0; DHCP_MAX_MESSAGE_SIZE];
            client.build_request(&mut request, 60).unwrap();
            let renewed = client
                .process_response_payload(response_payload(&buf), 60)
                .unwrap();
            assert!(
                matches!(renewed, DhcpResponseResult::Ack(ack) if ack.lease.server_ip == alternate)
            );
            assert_eq!(client.state(), DhcpState::Bound);
            assert!(client.check_timeout(160, 1).await);
            assert_eq!(client.state(), DhcpState::Init);
            assert!(
                client
                    .process_response_payload(response_payload(&buf), 161)
                    .is_err()
            );
            assert!(client.lease().is_none());
        }
        _ => panic!("expected Ack"),
    }
}

#[cfg(test)]
#[test]
fn rebinding_keeps_the_address_and_accepts_a_new_server_only_from_t2() {
    use super::state_machine::LeaseRequest;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::{context::tests::runtime_fixture, manager::NetIfId};
    use core::task::{Context, Poll, Waker};
    use kernel_api::resource::net::PacketPayload;

    let client = DhcpClient::new(
        runtime_fixture(),
        NetIfId(1),
        crate::net::l2::ethernet::MacAddress::new([2, 0, 0, 0, 0, 1]),
    );
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 10, 10]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: None,
        server_ip: Ipv4Address::new([192, 168, 10, 1]),
        lease_time: 7740,
        t1: 60,
        t2: 3900,
        obtained_at: 0,
    };
    *client.lease.lock().unwrap() = Some(lease);
    *client.state.lock().unwrap() = DhcpState::Bound;
    client.xid.store(1234, Ordering::SeqCst);
    let timeout = |now| {
        let mut future = core::pin::pin!(client.check_timeout(now, 1));
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
    };
    let alternate = Ipv4Address::new([192, 168, 10, 2]);
    let reply = |address: Ipv4Address| {
        let mut bytes = [0; DhcpHeader::SIZE + 20];
        bytes[0..3].copy_from_slice(&[DhcpOperation::Reply as u8, 1, 6]);
        bytes[4..8].copy_from_slice(&1234u32.to_be_bytes());
        bytes[16..20].copy_from_slice(address.as_bytes());
        bytes[28..34].copy_from_slice(client.mac_address.as_bytes());
        let opts = &mut bytes[DhcpHeader::SIZE..];
        opts[..4].copy_from_slice(&DHCP_MAGIC_COOKIE);
        opts[4..9].copy_from_slice(&[
            DhcpOption::MessageType as u8,
            1,
            DhcpMessageType::Ack as u8,
            DhcpOption::ServerIdentifier as u8,
            4,
        ]);
        opts[9..13].copy_from_slice(alternate.as_bytes());
        opts[13..15].copy_from_slice(&[DhcpOption::LeaseTime as u8, 4]);
        opts[15..19].copy_from_slice(&3600u32.to_be_bytes());
        opts[19] = DhcpOption::End as u8;
        PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap()
    };

    // Both phases outlast the retry budget used for initial acquisition.
    let mut request = [0; DHCP_MAX_MESSAGE_SIZE];
    for (start, phase) in [(60, DhcpState::Renewing), (3900, DhcpState::Rebinding)] {
        for offset in [0, 1920, 2880, 3360, 3600, 3720, 3780] {
            let now = start + offset;
            assert_eq!(timeout(now - 1), Poll::Ready(false));
            assert_eq!(timeout(now), Poll::Ready(true));
            assert_eq!(client.state(), phase);
            assert_eq!(client.lease(), Some(lease));
            client.build_request(&mut request, now).unwrap();
            assert_eq!(&request[4..8], &1234u32.to_be_bytes());
            let attempt = LeaseRequest::capture(&client, phase).unwrap();
            if offset == 0 {
                attempt.finish(&client, now, false);
                assert_eq!(timeout(now + 1), Poll::Ready(true));
                client.build_request(&mut request, now + 1).unwrap();
                assert_eq!(&request[4..8], &1234u32.to_be_bytes());
                LeaseRequest::capture(&client, phase)
                    .unwrap()
                    .finish(&client, now + 1, true);
            } else {
                attempt.finish(&client, now, true);
            }
        }
        if phase == DhcpState::Renewing {
            assert!(
                client
                    .process_response_payload(reply(lease.ip_address), 3899)
                    .is_err()
            );
        }
    }
    assert!(
        client
            .process_response_payload(reply(Ipv4Address::new([192, 168, 10, 11])), 7681)
            .is_err()
    );
    let pending = LeaseRequest::capture(&client, DhcpState::Rebinding).unwrap();
    let result = client
        .process_response_payload(reply(lease.ip_address), 7682)
        .unwrap();
    assert!(matches!(result, DhcpResponseResult::Ack(ack) if ack.lease.server_ip == alternate));
    assert_eq!(client.state(), DhcpState::Bound);
    pending.finish(&client, 7682, false);
    assert_eq!(client.lease().unwrap().server_ip, alternate);
    assert_eq!(timeout(7683), Poll::Ready(false));

    // A manual renewal before T1 sends once without waiting for the retry timer.
    client.force_renew_or_restart(7683);
    assert_eq!(timeout(7683), Poll::Ready(true));
    client.build_request(&mut request, 7683).unwrap();
    LeaseRequest::capture(&client, DhcpState::Renewing)
        .unwrap()
        .finish(&client, 7683, true);
    assert_eq!(timeout(7684), Poll::Ready(false));
}

#[cfg(test)]
#[test]
fn lease_deadline_withdraws_published_address_before_retries() {
    use crate::net::runtime::{context::tests::runtime_fixture, manager};
    use core::task::{Context, Poll, Waker};

    let runtime = runtime_fixture();
    manager::init_network_manager_in(runtime);
    let id =
        manager::register_interface_in(runtime, "lease", manager::PrimaryPreference::Auto).unwrap();
    let config = crate::net::runtime::stack::NetworkConfig::default();
    manager::set_interface_config_in(runtime, id, config).unwrap();
    manager::set_interface_link_state_in(runtime, id, manager::LinkState::Up).unwrap();
    let client = DhcpClient::new(runtime, id, config.mac);
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 10, 10]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: None,
        server_ip: Ipv4Address::new([192, 168, 10, 1]),
        lease_time: 10,
        t1: 5,
        t2: 8,
        obtained_at: 123,
    };
    let ack = || DhcpAckResult {
        lease,
        dns_servers: Vec::new(),
        domain_name: None,
    };
    let address = || {
        manager::get_interface_in(runtime, id)
            .unwrap()
            .unwrap()
            .config
            .unwrap()
            .ipv4
            .address
    };
    let poll_timeout = |now| {
        let mut future = core::pin::pin!(client.check_timeout(now, 1000));
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
    };
    for state in [
        DhcpState::Bound,
        DhcpState::Renewing,
        DhcpState::Rebinding,
        DhcpState::Informing,
    ] {
        *client.lease.lock().unwrap() = Some(lease);
        *client.state.lock().unwrap() = state;
        client.publish_ack(ack());
        assert_eq!(address(), lease.ip_address);
        assert_eq!(poll_timeout(10_123), Poll::Ready(true));
        assert_eq!(client.state(), DhcpState::Init);
        assert!(client.lease().is_none());
        client.publish_ack(ack());
        assert_eq!(address(), Ipv4Address::ANY);
    }

    *client.lease.lock().unwrap() = Some(lease);
    *client.state.lock().unwrap() = DhcpState::Bound;
    client.publish_ack(ack());
    assert_eq!(poll_timeout(10_122), Poll::Ready(true));
    assert_eq!(client.state(), DhcpState::Rebinding);
    assert_eq!(address(), lease.ip_address);
    assert_eq!(poll_timeout(10_124), Poll::Ready(true));
    assert_eq!(address(), Ipv4Address::ANY);
}

#[cfg(test)]
#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_build_lease_defaults_large_timers_without_overflow() {
    let header = DhcpHeader {
        op: DhcpOperation::Reply as u8,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 0u32.to_be_bytes(),
        secs: 0u16.to_be_bytes(),
        flags: 0u16.to_be_bytes(),
        ciaddr: [0; 4],
        yiaddr: [10, 0, 0, 42],
        siaddr: [10, 0, 0, 1],
        giaddr: [0; 4],
        chaddr: [0; 16],
        sname: [0; 64],
        file: [0; 128],
    };
    let opts = ParsedOptions {
        message_type: Some(DhcpMessageType::Ack),
        subnet_mask: None,
        router: None,
        dns_servers: Vec::new(),
        lease_time: u32::MAX,
        renewal_time: None,
        rebinding_time: None,
        server_id: None,
        domain_name: None,
    };

    let lease = DhcpClient::build_lease(&header, &opts, 123);

    assert_eq!(lease.lease_time, u32::MAX);
    assert!(!lease.is_expired(u64::MAX, 1));
    assert_eq!(lease.t1, u32::MAX / 2);
    assert_eq!(lease.t2, ((u32::MAX as u64 * 7) / 8) as u32);
    assert_eq!(lease.ip_address, Ipv4Address::new([10, 0, 0, 42]));
    assert_eq!(lease.server_ip, Ipv4Address::new([10, 0, 0, 1]));
}

#[cfg(feature = "qemu-test-export")]
async fn assert_offer_probe_and_decline_flow() {
    use crate::net::l2::ethernet::MacAddress;

    use crate::net::runtime::{manager, stack};

    let runtime = crate::net::runtime::default_runtime();
    let if_id =
        manager::register_interface_in(runtime, "dhcp-probe", manager::PrimaryPreference::Never)
            .expect("DHCP probe interface");
    manager::set_interface_config_in(runtime, if_id, stack::NetworkConfig::default())
        .expect("DHCP probe configuration");
    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Up)
        .expect("DHCP probe link");

    let client = DhcpClient::new(runtime, if_id, MacAddress::new([7, 7, 7, 7, 7, 7]));
    client.xid.store(0x3333_4444, Ordering::SeqCst);
    *client.state.lock().expect("DHCP state") = DhcpState::Selecting;

    // Build an OFFER packet
    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x3333_4444u32.to_be_bytes());
    buf[16..20].copy_from_slice(&[10, 0, 0, 9]); // yiaddr
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Offer as u8;
    offset += 3;

    // Server Identifier
    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&[10, 0, 0, 1]);
    offset += 6;
    buf[offset] = DhcpOption::End as u8;

    // Process offer (should send ARP probe and set probe timestamp)
    let _ = client
        .process_response_payload(response_payload(&buf), 100)
        .expect("Offer should be processed");
    assert!(client.offered_lease.lock().unwrap().is_some());
    assert!(client.offered_probe_at.load(Ordering::SeqCst) != 0);

    // The poll may return Pending and move CPUs before the query completes.
    // Publish the conflict through each online CPU's normal command queue.
    let report = crate::net::runtime::command::broadcast_command_in(runtime, || {
        crate::net::runtime::command::RuntimeCommand::Control(
            crate::net::runtime::command::ControlCommand::ArpInsert {
                if_id,
                ip: [10, 0, 0, 9],
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            },
        )
    });
    assert!(report.targets > 0);
    assert_eq!(report.enqueued, report.targets);
    assert_eq!(report.unavailable, 0);
    assert_eq!(report.saturated, 0);

    // Advance time beyond PROBE_WAIT_SECS
    assert!(client.check_timeout(200, 1).await);
    // Offer should have been cleared due to conflict
    assert!(client.offered_lease.lock().unwrap().is_none());
    // Decline should have been recorded
    assert_eq!(
        client.last_declined_ip(),
        Some(Ipv4Address::new([10, 0, 0, 9]))
    );
    assert!(manager::unregister_interface_in(runtime, if_id).unwrap());
}

#[cfg(feature = "qemu-test-export")]
async fn assert_drive_init_sends_discover_and_enters_selecting() {
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );
    assert_eq!(client.state(), DhcpState::Init);
    client.drive(123, 1).await.expect("drive failed");
    assert_eq!(client.state(), DhcpState::Selecting);
}

#[cfg(feature = "qemu-test-export")]
fn assert_force_renew_or_restart_paths() {
    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        crate::net::l2::ethernet::MacAddress::ZERO,
    );
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 1, 10]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([192, 168, 1, 1])),
        server_ip: Ipv4Address::new([192, 168, 1, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Bound;
    }
    client.force_renew_or_restart(100);
    assert_eq!(client.state(), DhcpState::Renewing);
    assert!(client.lease().is_some());

    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Requesting;
    }
    {
        let mut o = client.offered_lease.lock().unwrap();
        *o = Some(DhcpLease {
            ip_address: Ipv4Address::new([10, 0, 0, 5]),
            subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
            gateway: Some(Ipv4Address::new([10, 0, 0, 1])),
            server_ip: Ipv4Address::new([10, 0, 0, 1]),
            lease_time: 1200,
            t1: 600,
            t2: 900,
            obtained_at: 0,
        });
    }
    client.force_renew_or_restart(200);
    assert_eq!(client.state(), DhcpState::Init);
    assert!(client.lease().is_none());
    assert!(client.offered_lease.lock().unwrap().is_none());
}

#[cfg(feature = "qemu-test-export")]
fn assert_build_inform_sets_ciaddr_and_message_type() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([1, 1, 1, 1, 1, 1]),
    );
    let lease = DhcpLease {
        ip_address: Ipv4Address::new([192, 168, 1, 77]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([192, 168, 1, 1])),
        server_ip: Ipv4Address::new([192, 168, 1, 1]),
        lease_time: 3600,
        t1: 1800,
        t2: 3150,
        obtained_at: 0,
    };

    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }

    let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
    let len = client
        .build_inform(&mut buf, 123)
        .expect("build_inform failed");

    assert_eq!(&buf[12..16], lease.ip_address.as_bytes());

    let opts = &buf[DhcpHeader::SIZE..len];
    assert!(
        opts.windows(3)
            .any(|w| w[0] == DhcpOption::MessageType as u8
                && w[1] == 1
                && w[2] == DhcpMessageType::Inform as u8)
    );
    assert!(!dhcp_options_contain(opts, DhcpOption::RequestedIp));
}

#[cfg(feature = "qemu-test-export")]
fn assert_process_response_ack_informing_accepts_zero_yiaddr() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([2, 2, 2, 2, 2, 2]),
    );
    client.xid.store(0x4242_3535, Ordering::SeqCst);

    let lease = DhcpLease {
        ip_address: Ipv4Address::new([10, 0, 0, 42]),
        subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
        gateway: Some(Ipv4Address::new([10, 0, 0, 1])),
        server_ip: Ipv4Address::new([10, 0, 0, 1]),
        lease_time: 7200,
        t1: 3600,
        t2: 6300,
        obtained_at: 10,
    };

    {
        let mut l = client.lease.lock().unwrap();
        *l = Some(lease);
    }
    {
        let mut s = client.state.lock().unwrap();
        *s = DhcpState::Informing;
    }

    let mut buf = [0u8; DhcpHeader::SIZE + 64];
    buf[0] = DhcpOperation::Reply as u8;
    buf[1] = 1;
    buf[2] = 6;
    buf[4..8].copy_from_slice(&0x4242_3535u32.to_be_bytes());
    // INFORM ACK では yiaddr が 0 の場合がある
    buf[16..20].copy_from_slice(&[0, 0, 0, 0]);
    buf[28..34].copy_from_slice(client.mac_address.as_bytes());

    let mut offset = DhcpHeader::SIZE;
    buf[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
    offset += 4;

    // Message Type: ACK
    buf[offset] = DhcpOption::MessageType as u8;
    buf[offset + 1] = 1;
    buf[offset + 2] = DhcpMessageType::Ack as u8;
    offset += 3;

    // Server Identifier
    buf[offset] = DhcpOption::ServerIdentifier as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(lease.server_ip.as_bytes());
    offset += 6;

    // DNS update in INFORM ACK
    buf[offset] = DhcpOption::DnsServer as u8;
    buf[offset + 1] = 4;
    buf[offset + 2..offset + 6].copy_from_slice(&[1, 1, 1, 1]);
    offset += 6;

    buf[offset] = DhcpOption::End as u8;

    let res = client
        .process_response_payload(response_payload(&buf), 999)
        .expect("INFORM ACK should be accepted");
    match res {
        DhcpResponseResult::Ack(updated) => {
            assert_eq!(updated.lease.ip_address, lease.ip_address);
            assert_eq!(updated.lease.lease_time, lease.lease_time);
            assert_eq!(updated.lease.t1, lease.t1);
            assert_eq!(updated.lease.t2, lease.t2);
            assert_eq!(updated.lease.server_ip, lease.server_ip);
            assert_eq!(updated.dns_servers.len(), 1);
            assert_eq!(updated.dns_servers[0], Ipv4Address::new([1, 1, 1, 1]));
        }
        _ => panic!("expected Ack"),
    }

    assert_eq!(client.state(), DhcpState::Bound);
}

#[cfg(feature = "qemu-test-export")]
fn assert_inform_requires_active_lease() {
    use crate::net::l2::ethernet::MacAddress;

    let client = DhcpClient::new(
        crate::net::runtime::default_runtime(),
        crate::net::runtime::manager::NetIfId(1),
        MacAddress::new([3, 3, 3, 3, 3, 3]),
    );
    assert!(client.inform(100).is_err());
    assert_eq!(client.state(), DhcpState::Init);
}
