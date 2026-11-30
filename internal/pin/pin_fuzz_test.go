package pin

import "testing"

func FuzzCanonicalize(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":"hello"}`))
	f.Add([]byte(`{"nested":[true,false,null,1.500]}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		h1, err1 := HashCanonicalJSON(data)
		h2, err2 := HashCanonicalJSON(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic error: %v vs %v", err1, err2)
		}
		if err1 == nil && h1 != h2 {
			t.Fatalf("non-deterministic hash: %s vs %s", h1, h2)
		}
	})
}
