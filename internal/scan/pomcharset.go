package scan

// The encodings a pom.xml declares besides UTF-8 that are common in older projects (ISO-8859-1, windows-1252), and
// UTF-16 by its byte order mark, decoded to UTF-8 for the XML decoder.

import (
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// cp1252High are windows-1252's characters for 0x80-0x9F; the rest of the byte range is ISO-8859-1's (the byte
// is the code point). The five bytes windows-1252 leaves undefined keep their ISO-8859-1 control character.
var cp1252High = [32]rune{
	0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
	0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
}

// singleByteCharsets are the encoding labels decoded here, lowercased: true for windows-1252, false for ISO-8859-1
// (and US-ASCII, its subset).
var singleByteCharsets = map[string]bool{
	"iso-8859-1": false, "iso8859-1": false, "iso_8859-1": false, "latin1": false, "latin-1": false, "l1": false,
	"iso-latin-1": false, "us-ascii": false, "ascii": false,
	"windows-1252": true, "cp1252": true, "x-cp1252": true,
}

// decodeSingleByte decodes ISO-8859-1, or windows-1252 when cp1252, to UTF-8.
func decodeSingleByte(in io.Reader, cp1252 bool) (io.Reader, error) {
	raw, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		switch {
		case cp1252 && c >= 0x80 && c < 0xA0:
			b.WriteRune(cp1252High[c-0x80])
		default:
			b.WriteRune(rune(c))
		}
	}
	return strings.NewReader(b.String()), nil
}

// decodeUTF16 decodes a document starting with a UTF-16 byte order mark to UTF-8; ok is false for any other.
func decodeUTF16(raw []byte) (out []byte, ok bool) {
	if len(raw) < 2 {
		return nil, false
	}
	var big bool
	switch {
	case raw[0] == 0xFF && raw[1] == 0xFE:
	case raw[0] == 0xFE && raw[1] == 0xFF:
		big = true
	default:
		return nil, false
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 2; i+1 < len(raw); i += 2 {
		if big {
			units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
		} else {
			units = append(units, uint16(raw[i+1])<<8|uint16(raw[i]))
		}
	}
	out = make([]byte, 0, len(units))
	for _, r := range utf16.Decode(units) {
		out = utf8.AppendRune(out, r)
	}
	return out, true
}
