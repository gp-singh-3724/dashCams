package refdec

import (
	"encoding/binary"
	"time"
)

// Status word bit positions used by the location report. Everything above bit 3
// is vendor or profile territory and is deliberately not interpreted here.
const (
	statusBitACCOn         = 0
	statusBitFixed         = 1
	statusBitSouthLatitude = 2
	statusBitWestLongitude = 3
)

// degreeScale converts the on-wire integer coordinate, which is degrees
// multiplied by one million, back to degrees.
const degreeScale = 1e6

// speedScale converts the on-wire speed, which is in tenths of a kilometre per
// hour, back to kilometres per hour.
const speedScale = 10.0

// fixedFieldsLen is the length of the location report's fixed part: alarm,
// status, latitude, longitude, altitude, speed, direction and timestamp.
const fixedFieldsLen = 4 + 4 + 4 + 4 + 2 + 2 + 2 + 6

// decodeLocationReport decodes 0x0200 in full: the fixed fields, then the
// extra information list that runs to the end of the body.
func decodeLocationReport(frame *OracleFrame, c *bodyCursor, loc *time.Location) {
	if c.remaining() < fixedFieldsLen {
		c.fail("body.location", fixedFieldsLen)
		c.rest("body.raw")
		return
	}

	p := &OraclePosition{}
	frame.Position = p

	p.Alarm, _ = c.u32("body.alarm")
	p.Status, _ = c.u32("body.status")

	p.ACCOn = p.Status&(1<<statusBitACCOn) != 0
	p.Fixed = p.Status&(1<<statusBitFixed) != 0
	p.SouthLatitude = p.Status&(1<<statusBitSouthLatitude) != 0
	p.WestLongitude = p.Status&(1<<statusBitWestLongitude) != 0

	// The four status bits are slices of the status word, so they report that
	// word's span, exactly as the header's body properties bits do.
	statusOffset := c.base + 4
	statusBytes := c.body[4:8]
	frame.addField("body.status.acc_on", statusOffset, 4, statusBytes, p.ACCOn)
	frame.addField("body.status.fixed", statusOffset, 4, statusBytes, p.Fixed)
	frame.addField("body.status.south_latitude", statusOffset, 4, statusBytes, p.SouthLatitude)
	frame.addField("body.status.west_longitude", statusOffset, 4, statusBytes, p.WestLongitude)

	p.LatitudeRaw, _ = c.u32("body.latitude_raw")
	p.LongitudeRaw, _ = c.u32("body.longitude_raw")

	p.Latitude = float64(p.LatitudeRaw) / degreeScale
	if p.SouthLatitude {
		p.Latitude = -p.Latitude
	}
	p.Longitude = float64(p.LongitudeRaw) / degreeScale
	if p.WestLongitude {
		p.Longitude = -p.Longitude
	}
	frame.addField("body.latitude", c.base+8, 4, c.body[8:12], p.Latitude)
	frame.addField("body.longitude", c.base+12, 4, c.body[12:16], p.Longitude)

	p.Altitude, _ = c.u16("body.altitude")
	p.SpeedRaw, _ = c.u16("body.speed_raw")
	p.SpeedKPH = float64(p.SpeedRaw) / speedScale
	frame.addField("body.speed_kph", c.base+18, 2, c.body[18:20], p.SpeedKPH)
	p.Direction, _ = c.u16("body.direction")

	timeBytes, ok := c.take("body.time", 6)
	if !ok {
		return
	}
	p.TimeBCD = copyBytes(timeBytes)
	digits, validBCD := bcdDigits(timeBytes)
	p.TimeDigits = digits
	frame.addField("body.time_bcd", c.base+22, 6, timeBytes, digits)

	if !validBCD {
		frame.addFinding("body.time: timestamp " + digits + " is not valid BCD")
	} else {
		when, valid := bcdTime(timeBytes, loc)
		if valid {
			p.Time = when
			p.TimeValid = true
			frame.addField("body.time", c.base+22, 6, timeBytes, when)
		} else {
			frame.addFinding("body.time: timestamp " + digits + " is not a real calendar time")
		}
	}

	decodeExtras(frame, c)
}

// bcdTime resolves a six-byte YYMMDDhhmmss timestamp in loc. The year is two
// digits and is taken as 2000 plus that value, which is the only reading the
// protocol allows. It reports validity rather than silently normalising an
// impossible date, because a normalised nonsense date is exactly the kind of
// difference an oracle exists to catch.
func bcdTime(b []byte, loc *time.Location) (time.Time, bool) {
	if len(b) != 6 {
		return time.Time{}, false
	}
	parts := make([]int, 6)
	for i := 0; i < 6; i++ {
		v, ok := bcdPair(b[i])
		if !ok {
			return time.Time{}, false
		}
		parts[i] = v
	}
	year, month, day := 2000+parts[0], parts[1], parts[2]
	hour, minute, second := parts[3], parts[4], parts[5]
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}, false
	}
	if hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	when := time.Date(year, time.Month(month), day, hour, minute, second, 0, loc)
	// time.Date normalises an overlong day such as the thirty-first of
	// February, so reject anything it moved.
	if when.Year() != year || int(when.Month()) != month || when.Day() != day {
		return time.Time{}, false
	}
	return when, true
}

// decodeExtras decodes the extra information list: identifier, length, value,
// repeated to the end of the body.
func decodeExtras(frame *OracleFrame, c *bodyCursor) {
	index := 0
	for c.remaining() > 0 {
		if c.remaining() < 2 {
			frame.addFinding("body.extra[" + itoa(index) +
				"]: only 1 byte left, an entry needs at least 2")
			c.rest("body.extra_truncated")
			return
		}
		prefix := "body.extra[" + itoa(index) + "]"
		id, ok := c.u8(prefix + ".id")
		if !ok {
			return
		}
		valueLen, ok := c.u8(prefix + ".len")
		if !ok {
			return
		}
		if c.remaining() < int(valueLen) {
			frame.addFinding(prefix + ": declared length " + itoa(int(valueLen)) +
				" exceeds the " + itoa(c.remaining()) + " byte(s) remaining")
			c.rest("body.extra_truncated")
			return
		}
		value, ok := c.blob(prefix+".value", int(valueLen))
		if !ok {
			return
		}

		tlv := OracleTLV{
			ID:     id,
			Len:    int(valueLen),
			Offset: c.base + c.pos - int(valueLen) - 2,
			Value:  value,
		}
		if name, decoded, known := decodeExtra(id, value); known {
			tlv.Known = true
			tlv.Decoded = decoded
			frame.addField(prefix+"."+name, c.base+c.pos-int(valueLen), int(valueLen), value, decoded)
		} else {
			frame.addFinding(prefix + ": identifier 0x" + hexString([]byte{id}) +
				" with length " + itoa(int(valueLen)) + " is not decoded here")
		}
		if frame.Position != nil {
			frame.Position.Extras = append(frame.Position.Extras, tlv)
		}
		index++
	}
}

// decodeExtra interprets one standard extra information entry. It reports
// known only when both the identifier and the declared length match the
// specification, so that a vendor reusing a standard identifier with a
// different width shows up as unknown rather than as a wrong number.
func decodeExtra(id uint8, value []byte) (name string, decoded any, known bool) {
	switch {
	case id == 0x01 && len(value) == 4:
		// Odometer, in tenths of a kilometre.
		return "mileage_km", float64(binary.BigEndian.Uint32(value)) / 10.0, true
	case id == 0x02 && len(value) == 2:
		// Fuel, in tenths of a litre.
		return "fuel_litres", float64(binary.BigEndian.Uint16(value)) / 10.0, true
	case id == 0x03 && len(value) == 2:
		// Speed from the tachograph, in tenths of a kilometre per hour.
		return "recorder_speed_kph", float64(binary.BigEndian.Uint16(value)) / 10.0, true
	case id == 0x04 && len(value) == 2:
		return "alarm_event_id", binary.BigEndian.Uint16(value), true
	case id == 0x25 && len(value) == 4:
		return "vehicle_signal_status", binary.BigEndian.Uint32(value), true
	case id == 0x2A && len(value) == 2:
		return "io_status", binary.BigEndian.Uint16(value), true
	case id == 0x2B && len(value) == 4:
		return "analogue", binary.BigEndian.Uint32(value), true
	case id == 0x30 && len(value) == 1:
		return "wireless_signal_strength", value[0], true
	case id == 0x31 && len(value) == 1:
		return "satellite_count", value[0], true
	}
	return "", nil, false
}
