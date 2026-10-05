package dump

import "strconv"

// messageNames maps a JT/T 808 and JT/T 1078 message identifier to a short
// human name.
//
// The registry deliberately stores constructors rather than names — nothing on
// the decode path needs a name — so the table lives here, in the tool whose
// entire job is to be read by a person. An identifier absent from this table is
// still decoded; it is simply reported as unnamed, which is itself the finding.
var messageNames = map[uint16]string{
	// Uplink, device to platform.
	0x0001: "terminal general response",
	0x0002: "terminal heartbeat",
	0x0003: "terminal logout",
	0x0100: "terminal registration",
	0x0102: "terminal authentication",
	0x0104: "query parameters response",
	0x0107: "query attributes response",
	0x0108: "upgrade result notification",
	0x0200: "location report",
	0x0704: "location batch upload",
	0x0800: "multimedia event report",
	0x0801: "multimedia data upload",
	0x0900: "data uplink pass-through",
	0x1003: "terminal audio/video attributes",
	0x1205: "terminal resource list",
	0x1206: "file upload complete",

	// Downlink, platform to device.
	0x8001: "platform general response",
	0x8003: "retransmission request",
	0x8100: "registration response",
	0x8103: "set terminal parameters",
	0x8104: "query all parameters",
	0x8105: "terminal control",
	0x8106: "query specified parameters",
	0x8107: "query terminal attributes",
	0x8108: "issue upgrade package",
	0x8201: "query location",
	0x8202: "temporary location tracking",
	0x8300: "text message",
	0x8800: "multimedia upload response",
	0x8801: "camera shoot command",
	0x8802: "stored media query",
	0x8803: "stored media upload",
	0x8900: "data downlink pass-through",
	0x9101: "live video request",
	0x9102: "live video control",
	0x9105: "live video status notification",
	0x9201: "playback request",
	0x9202: "playback control",
	0x9205: "resource query",
	0x9206: "file upload request",
	0x9207: "file upload control",
}

// MessageName returns the human name of a message identifier, and whether the
// identifier is named at all.
func MessageName(id uint16) (string, bool) {
	name, ok := messageNames[id]
	return name, ok
}

// unnamedMessage is what the renderers print for an identifier with no name.
const unnamedMessage = "unnamed message"

// messageLabel returns the name of a message identifier, or a placeholder.
func messageLabel(id uint16) string {
	if name, ok := messageNames[id]; ok {
		return name
	}
	return unnamedMessage
}

// hexID renders a message identifier in the 0xNNNN form used everywhere in the
// standard and in vendor correspondence.
func hexID(id uint16) string {
	s := strconv.FormatUint(uint64(id), 16)
	for len(s) < 4 {
		s = "0" + s
	}
	return "0x" + s
}

// hexByte renders one byte as 0xNN.
func hexByte(b byte) string {
	s := strconv.FormatUint(uint64(b), 16)
	if len(s) < 2 {
		s = "0" + s
	}
	return "0x" + s
}
