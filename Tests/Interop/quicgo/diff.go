package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type diffHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type diffRequest struct {
	Op      string         `json:"op"`
	Blocks  []string       `json:"blocks,omitempty"`  // base64-encoded wire blocks
	Lists   [][]diffHeader `json:"lists,omitempty"`   // header lists to encode
	Inputs  []string       `json:"inputs,omitempty"`  // base64 raw inputs for Huffman / varint / h2 frames
	Values  []uint64       `json:"values,omitempty"`  // integer inputs for quicvarint-encode
	MaxSize uint32         `json:"maxSize,omitempty"` // dynamic table size
}

type diffFrame struct {
	Type     uint8  `json:"type"`
	Flags    uint8  `json:"flags"`
	StreamID uint32 `json:"streamID"`
	Length   uint32 `json:"length"`
}

type diffBlockResult struct {
	Headers  []diffHeader `json:"headers,omitempty"`
	Bytes    *string      `json:"bytes,omitempty"` // base64 (nil on error, "" on empty)
	Value    *uint64      `json:"value,omitempty"`
	Consumed *int         `json:"consumed,omitempty"`
	Frames   []diffFrame  `json:"frames,omitempty"`
	Error    string       `json:"error,omitempty"`
}

type diffResponse struct {
	Results []diffBlockResult `json:"results"`
}

func diff() {
	var req diffRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, "decode request:", err)
		os.Exit(2)
	}
	var resp diffResponse
	switch req.Op {
	case "hpack-decode":
		resp.Results = diffHPACKDecode(req.Blocks, req.MaxSize)
	case "hpack-encode":
		resp.Results = diffHPACKEncode(req.Lists, req.MaxSize)
	case "hpack-decode-independent":
		resp.Results = diffHPACKDecodeIndependent(req.Blocks, req.MaxSize)
	case "qpack-decode":
		resp.Results = diffQPACKDecode(req.Blocks)
	case "qpack-encode":
		resp.Results = diffQPACKEncode(req.Lists)
	case "huffman-encode":
		resp.Results = diffHuffmanEncode(req.Inputs)
	case "huffman-decode":
		resp.Results = diffHuffmanDecode(req.Inputs)
	case "quicvarint-encode":
		resp.Results = diffQUICVarintEncode(req.Values)
	case "quicvarint-decode":
		resp.Results = diffQUICVarintDecode(req.Inputs)
	case "h2-frame-decode":
		resp.Results = diffH2FrameDecode(req.Inputs)
	default:
		fmt.Fprintln(os.Stderr, "unknown diff op:", req.Op)
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(resp)
}

func diffHPACKDecode(blocks []string, maxSize uint32) []diffBlockResult {
	if maxSize == 0 {
		maxSize = 4096
	}
	dec := hpack.NewDecoder(maxSize, nil)
	out := make([]diffBlockResult, len(blocks))
	for i, b64 := range blocks {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		fields, err := dec.DecodeFull(raw)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		hs := make([]diffHeader, len(fields))
		for j, f := range fields {
			hs[j] = diffHeader{Name: f.Name, Value: f.Value}
		}
		out[i] = diffBlockResult{Headers: hs}
	}
	return out
}

func diffHPACKDecodeIndependent(blocks []string, maxSize uint32) []diffBlockResult {
	if maxSize == 0 {
		maxSize = 4096
	}
	out := make([]diffBlockResult, len(blocks))
	for i, b64 := range blocks {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		dec := hpack.NewDecoder(maxSize, nil)
		fields, err := dec.DecodeFull(raw)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		hs := make([]diffHeader, len(fields))
		for j, f := range fields {
			hs[j] = diffHeader{Name: f.Name, Value: f.Value}
		}
		out[i] = diffBlockResult{Headers: hs}
	}
	return out
}

func diffHPACKEncode(lists [][]diffHeader, maxSize uint32) []diffBlockResult {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	if maxSize > 0 {
		enc.SetMaxDynamicTableSizeLimit(maxSize)
		enc.SetMaxDynamicTableSize(maxSize)
	}
	out := make([]diffBlockResult, len(lists))
	for i, list := range lists {
		buf.Reset()
		var encodeErr error
		for _, h := range list {
			if err := enc.WriteField(hpack.HeaderField{Name: h.Name, Value: h.Value}); err != nil {
				encodeErr = err
				break
			}
		}
		if encodeErr != nil {
			out[i] = diffBlockResult{Error: encodeErr.Error()}
		} else {
			out[i] = diffBlockResult{Bytes: strPtr(base64.StdEncoding.EncodeToString(buf.Bytes()))}
		}
	}
	return out
}

func diffQPACKDecode(blocks []string) []diffBlockResult {
	out := make([]diffBlockResult, len(blocks))
	for i, b64 := range blocks {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		dec := qpack.NewDecoder()
		next := dec.Decode(raw)
		hs := make([]diffHeader, 0)
		var decodeErr error
		for {
			f, err := next()
			if err == io.EOF {
				break
			}
			if err != nil {
				decodeErr = err
				break
			}
			hs = append(hs, diffHeader{Name: f.Name, Value: f.Value})
		}
		if decodeErr != nil {
			out[i] = diffBlockResult{Error: decodeErr.Error()}
		} else {
			out[i] = diffBlockResult{Headers: hs}
		}
	}
	return out
}

func diffQPACKEncode(lists [][]diffHeader) []diffBlockResult {
	out := make([]diffBlockResult, len(lists))
	for i, list := range lists {
		var buf bytes.Buffer
		enc := qpack.NewEncoder(&buf)
		var encodeErr error
		for _, h := range list {
			if err := enc.WriteField(qpack.HeaderField{Name: h.Name, Value: h.Value}); err != nil {
				encodeErr = err
				break
			}
		}
		if encodeErr != nil {
			out[i] = diffBlockResult{Error: encodeErr.Error()}
		} else {
			out[i] = diffBlockResult{Bytes: strPtr(base64.StdEncoding.EncodeToString(buf.Bytes()))}
		}
	}
	return out
}

func diffHuffmanEncode(inputs []string) []diffBlockResult {
	out := make([]diffBlockResult, len(inputs))
	for i, b64 := range inputs {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		encoded := hpack.AppendHuffmanString(nil, string(raw))
		out[i] = diffBlockResult{Bytes: strPtr(base64.StdEncoding.EncodeToString(encoded))}
	}
	return out
}

func diffHuffmanDecode(inputs []string) []diffBlockResult {
	out := make([]diffBlockResult, len(inputs))
	for i, b64 := range inputs {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		var buf bytes.Buffer
		if _, err := hpack.HuffmanDecode(&buf, raw); err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		out[i] = diffBlockResult{Bytes: strPtr(base64.StdEncoding.EncodeToString(buf.Bytes()))}
	}
	return out
}

func strPtr(s string) *string { return &s }

func diffQUICVarintEncode(values []uint64) []diffBlockResult {
	out := make([]diffBlockResult, len(values))
	for i, v := range values {
		if v > quicvarint.Max {
			out[i] = diffBlockResult{Error: "exceeds max"}
			continue
		}
		enc := quicvarint.Append(nil, v)
		out[i] = diffBlockResult{Bytes: strPtr(base64.StdEncoding.EncodeToString(enc))}
	}
	return out
}

func diffQUICVarintDecode(inputs []string) []diffBlockResult {
	out := make([]diffBlockResult, len(inputs))
	for i, b64 := range inputs {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		v, n, err := quicvarint.Parse(raw)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		out[i] = diffBlockResult{Value: &v, Consumed: &n}
	}
	return out
}

func diffH2FrameDecode(inputs []string) []diffBlockResult {
	out := make([]diffBlockResult, len(inputs))
	for i, b64 := range inputs {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			out[i] = diffBlockResult{Error: err.Error()}
			continue
		}
		fr := http2.NewFramer(io.Discard, bytes.NewReader(raw))
		fr.SetMaxReadFrameSize(16384)
		frames := make([]diffFrame, 0)
		var readErr error
		for {
			f, err := fr.ReadFrame()
			if err == io.EOF {
				break
			}
			if err != nil {
				readErr = err
				break
			}
			h := f.Header()
			frames = append(frames, diffFrame{
				Type:     uint8(h.Type),
				Flags:    uint8(h.Flags),
				StreamID: h.StreamID,
				Length:   h.Length,
			})
		}
		if readErr != nil {
			out[i] = diffBlockResult{Error: readErr.Error()}
		} else {
			out[i] = diffBlockResult{Frames: frames}
		}
	}
	return out
}
