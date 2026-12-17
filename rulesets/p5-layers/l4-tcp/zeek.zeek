# P5 layer rule (mmt-bench #88), l4-tcp: TCP SYN carrying payload.
# tcp_packet reports flags as a letter string ("S" = SYN only) and the raw
# segment payload; a SYN with non-empty payload is the trigger.
@load base/frameworks/notice

module P5Layers;

export {
	redef enum Notice::Type += { P5_L4_TCP_SYN_PAYLOAD };
}

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count,
		ack: count, len: count, payload: string)
	{
	if ( flags == "S" && |payload| > 0 )
		NOTICE([$note=P5_L4_TCP_SYN_PAYLOAD,
			$msg="TCP SYN carrying payload",
			$conn=c]);
	}
