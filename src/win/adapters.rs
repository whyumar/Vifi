//! Network adapter enumeration (IP Helper API).

use crate::backend::NetInfo;
use crate::model::*;
use std::net::Ipv4Addr;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKET_ADDRESS};

pub struct WinNet;

impl NetInfo for WinNet {
    fn adapters(&mut self) -> Vec<AdapterInfo> {
        list()
    }

    fn counters(&mut self, luid: u64) -> Option<(u64, u64)> {
        unsafe {
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            row.InterfaceLuid.Value = luid;
            if GetIfEntry2(&mut row) == NO_ERROR {
                Some((row.InOctets, row.OutOctets))
            } else {
                None
            }
        }
    }

    fn neighbors(&mut self, if_index: u32) -> Vec<(Ipv4Addr, String)> {
        let mut out = Vec::new();
        unsafe {
            let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
            if GetIpNetTable2(AF_INET, &mut table) != NO_ERROR || table.is_null() {
                return out;
            }
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            for r in rows {
                // 2 probe, 3 delay, 4 stale, 5 reachable, 6 permanent
                if r.InterfaceIndex != if_index || !(2..=6).contains(&r.State.0) || r.PhysicalAddressLength != 6 {
                    continue;
                }
                let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                let m = &r.PhysicalAddress[..6];
                if m.iter().all(|b| *b == 0xff) || ip.is_multicast() || ip.octets()[3] == 255 || ip.octets()[3] == 1 {
                    continue;
                }
                out.push((ip, format_mac(m)));
            }
            FreeMibTable(table as *const _);
        }
        out
    }
}

pub fn format_mac(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn v4_of(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    unsafe {
        if sa.lpSockaddr.is_null() {
            return None;
        }
        let base: *const SOCKADDR = sa.lpSockaddr;
        if (*base).sa_family != AF_INET {
            return None;
        }
        let v4 = &*(base as *const SOCKADDR_IN);
        Some(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()))
    }
}

pub fn classify(if_type: u32, name: &str, desc: &str) -> AdapterKind {
    let d = desc.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    const VIRTUAL: [&str; 9] =
        ["wi-fi direct", "hosted network", "hyper-v", "vmware", "virtualbox", "vethernet", "bluetooth", "npcap", "loopback"];
    if VIRTUAL.iter().any(|v| d.contains(v) || n.contains(v)) {
        return AdapterKind::Virtual;
    }
    const TUNNEL: [&str; 6] = ["wireguard", "wintun", "tap-windows", "openvpn", "wan miniport", "tun2socks"];
    if if_type == 131 || if_type == 23 || n.starts_with("vifi-") || TUNNEL.iter().any(|t| d.contains(t)) {
        return AdapterKind::Tunnel;
    }
    match if_type {
        71 => AdapterKind::WiFi,
        243 | 244 => AdapterKind::Cellular,
        6 => AdapterKind::Ethernet,
        _ => AdapterKind::Other,
    }
}

pub fn list() -> Vec<AdapterInfo> {
    let mut out = Vec::new();
    unsafe {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..4 {
            buf = vec![0u64; (size as usize).div_ceil(8)];
            let p = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
            let rc = GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(p), &mut size);
            if rc == NO_ERROR.0 {
                break;
            }
            if rc != ERROR_BUFFER_OVERFLOW.0 {
                return out;
            }
        }
        let mut cur = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            cur = a.Next;
            if a.IfType == 24 {
                continue; // loopback
            }
            let name = a.FriendlyName.to_string().unwrap_or_default();
            let desc = a.Description.to_string().unwrap_or_default();
            let guid = a.AdapterName.to_string().unwrap_or_default();
            let mut ipv4 = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                if let Some(ip) = v4_of(&(*u).Address) {
                    if !(ip.octets()[0] == 169 && ip.octets()[1] == 254) {
                        ipv4.push(ip);
                    }
                }
                u = (*u).Next;
            }
            let mut gateway = None;
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() && gateway.is_none() {
                gateway = v4_of(&(*g).Address);
                g = (*g).Next;
            }
            out.push(AdapterInfo {
                guid: guid.to_uppercase(),
                kind: classify(a.IfType, &name, &desc),
                name,
                description: desc,
                luid: a.Luid.Value,
                if_index: a.Anonymous1.Anonymous.IfIndex,
                up: a.OperStatus == IfOperStatusUp,
                ipv4,
                gateway,
                link_mbps: a.TransmitLinkSpeed / 1_000_000,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(71, "Wi-Fi", "Intel AX201"), AdapterKind::WiFi);
        assert_eq!(classify(6, "Ethernet", "Realtek PCIe GbE"), AdapterKind::Ethernet);
        assert_eq!(classify(6, "Ethernet 3", "TAP-Windows Adapter V9"), AdapterKind::Tunnel);
        assert_eq!(classify(71, "Local Area Connection* 3", "Microsoft Wi-Fi Direct Virtual Adapter"), AdapterKind::Virtual);
        assert_eq!(classify(6, "vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"), AdapterKind::Virtual);
        assert_eq!(classify(6, "vifi-wg", "WireGuard Tunnel"), AdapterKind::Tunnel);
        assert_eq!(classify(243, "Cellular", "Fibocom WWAN"), AdapterKind::Cellular);
    }

    #[test]
    fn mac_format() {
        assert_eq!(format_mac(&[0xAA, 0xBB, 0x0C, 1, 2, 3]), "aa:bb:0c:01:02:03");
    }
}
