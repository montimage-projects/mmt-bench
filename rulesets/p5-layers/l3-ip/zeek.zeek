# P5 layer rule (mmt-bench #88), l3-ip: IPv4 packet with TTL 99
# (corpus constant LAYER_TRIGGER_TTL). new_packet carries the IPv4 header
# in p$ip (present only on IPv4 packets).
@load base/frameworks/notice

module P5Layers;

export {
	redef enum Notice::Type += { P5_L3_IPV4_TTL };
}

const trigger_ttl: count = 99;

event new_packet(c: connection, p: pkt_hdr)
	{
	if ( p?$ip && p$ip$ttl == trigger_ttl )
		NOTICE([$note=P5_L3_IPV4_TTL,
			$msg=fmt("IPv4 packet with TTL %d", p$ip$ttl),
			$conn=c]);
	}
