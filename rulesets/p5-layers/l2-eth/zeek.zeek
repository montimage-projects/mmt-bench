# P5 layer rule (mmt-bench #88), l2-eth: ARP reply whose sender IP is in a
# watched set (198.18.0.10, 198.18.0.11 — corpus LAYER_ARP_WATCHED).
# The arp_reply event carries SPA (sender protocol address) directly.
@load base/frameworks/notice

module P5Layers;

export {
	redef enum Notice::Type += { P5_L2_ARP_WATCHED_SENDER };
}

const watched_senders: set[addr] = { 198.18.0.10, 198.18.0.11 };

# One notice per attack is the rule's contract with the truth gate — the
# framework's identifier dedup would dedup the replayed copies (#53), and
# its lazy-expiry race eats the first post-gap notice outright.
redef Notice::not_suppressed_types += { P5_L2_ARP_WATCHED_SENDER };

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string,
		TPA: addr, THA: string)
	{
	if ( SPA in watched_senders )
		NOTICE([$note=P5_L2_ARP_WATCHED_SENDER,
			$msg=fmt("ARP reply from watched sender %s", SPA),
			$src=SPA,
			$dst=TPA,
			$identifier=fmt("%s>%s", SPA, TPA)]);
	}
