package grpc

import (
	"bytes"
	"encoding/base64"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// FuzzWalk walks arbitrary bytes as a message with a known type (the
// nested FileDescriptorProto) and without one. It must not panic, and it
// must visit every string of a message that the protobuf library decodes.
func FuzzWalk(f *testing.F) {
	seed, _ := proto.Marshal(&descriptorpb.FileDescriptorProto{
		Name:    proto.String("a.proto"),
		Package: proto.String("x' OR '1'='1"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name:  proto.String("<script>"),
			Field: []*descriptorpb.FieldDescriptorProto{{Name: proto.String("../../etc/passwd"), Number: proto.Int32(1)}},
		}},
	})
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x03, 'a', 'b'})
	f.Add([]byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f})
	md := (&descriptorpb.FileDescriptorProto{}).ProtoReflect().Descriptor()
	f.Fuzz(func(t *testing.T, msg []byte) {
		Walk(msg, nil, func(string, func() string) error { return nil })

		var got []string
		err := Walk(msg, md, func(v string, path func() string) error {
			got = append(got, v)
			path()
			return nil
		})
		var m descriptorpb.FileDescriptorProto
		if proto.Unmarshal(msg, &m) != nil || err != nil {
			return
		}
		seen := map[string]bool{}
		for _, v := range got {
			seen[v] = true
		}
		var missing []string
		collectStrings(m.ProtoReflect(), func(s string) {
			if s != "" && !seen[s] {
				missing = append(missing, s)
			}
		})
		if len(missing) > 0 {
			t.Fatalf("Walk(%x) did not visit %q", msg, missing)
		}
	})
}

// collectStrings calls fn for every string field of m, recursively.
func collectStrings(m protoreflect.Message, fn func(string)) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		each := func(v protoreflect.Value) {
			switch fd.Kind() {
			case protoreflect.StringKind:
				fn(v.String())
			case protoreflect.MessageKind, protoreflect.GroupKind:
				collectStrings(v.Message(), fn)
			}
		}
		switch {
		case fd.IsList():
			for i := range v.List().Len() {
				each(v.List().Get(i))
			}
		case fd.IsMap():
		default:
			each(v)
		}
		return true
	})
}

// FuzzReader reads arbitrary gRPC and gRPC-Web text streams. It must not
// panic, and the bytes it passes on must be the bytes it read.
func FuzzReader(f *testing.F) {
	frame := []byte{0, 0, 0, 0, 3, 0x0a, 0x01, 'a'}
	f.Add(frame, false, "")
	f.Add([]byte(base64.StdEncoding.EncodeToString(frame)), true, "")
	f.Add([]byte{1, 0, 0, 0, 3, 1, 2, 3}, false, "gzip")
	f.Add([]byte{0, 0xff, 0xff, 0xff, 0xff}, false, "")
	f.Add([]byte("AAAAAAMKAWE=AAAAAAMKAWE="), true, "deflate")
	f.Fuzz(func(t *testing.T, body []byte, text bool, encoding string) {
		p := GRPC
		if text {
			p = WebText
		}
		r := NewReader(io.NopCloser(bytes.NewReader(body)), p, encoding, 1024, func(Message) error { return nil })
		got, err := io.ReadAll(r)
		if err != nil {
			return
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("passed on %q, read %q", got, body)
		}
	})
}
