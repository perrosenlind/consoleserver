package plugin

// A tiny WebAssembly binary encoder for hand-made test modules (wazero has
// no WAT parser). Only what the tests need: types, imports (functions),
// functions, one memory, exports, data segments.

const (
	tI32 = 0x7f
	tI64 = 0x7e
)

type wFuncType struct{ params, results []byte }

type wImport struct {
	mod, name string
	typ       int
}

type wFunc struct {
	typ    int
	locals []byte // one entry per local (type)
	body   []byte // instructions, without trailing end
}

type wExport struct {
	name string
	kind byte // 0 func, 2 memory
	idx  int
}

type wData struct {
	offset int
	bytes  []byte
}

type wModule struct {
	types   []wFuncType
	imports []wImport
	funcs   []wFunc
	memMin  int
	noMem   bool
	exports []wExport
	data    []wData
}

func uleb(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			out = append(out, b|0x80)
		} else {
			return append(out, b)
		}
	}
}

func sleb(v int64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func wstr(s string) []byte { return append(uleb(uint64(len(s))), s...) }

func vec(items [][]byte) []byte {
	out := uleb(uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func section(id byte, content []byte) []byte {
	return append(append([]byte{id}, uleb(uint64(len(content)))...), content...)
}

func (m wModule) encode() []byte {
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	var items [][]byte
	for _, t := range m.types {
		b := []byte{0x60}
		b = append(b, uleb(uint64(len(t.params)))...)
		b = append(b, t.params...)
		b = append(b, uleb(uint64(len(t.results)))...)
		b = append(b, t.results...)
		items = append(items, b)
	}
	out = append(out, section(1, vec(items))...)
	if len(m.imports) > 0 {
		items = nil
		for _, im := range m.imports {
			b := append(wstr(im.mod), wstr(im.name)...)
			b = append(b, 0x00)
			b = append(b, uleb(uint64(im.typ))...)
			items = append(items, b)
		}
		out = append(out, section(2, vec(items))...)
	}
	items = nil
	for _, f := range m.funcs {
		items = append(items, uleb(uint64(f.typ)))
	}
	out = append(out, section(3, vec(items))...)
	if !m.noMem {
		out = append(out, section(5, vec([][]byte{append([]byte{0x00}, uleb(uint64(m.memMin))...)}))...)
	}
	items = nil
	for _, e := range m.exports {
		b := append(wstr(e.name), e.kind)
		b = append(b, uleb(uint64(e.idx))...)
		items = append(items, b)
	}
	out = append(out, section(7, vec(items))...)
	items = nil
	for _, f := range m.funcs {
		var body []byte
		// locals: each as (count=1, type)
		var ls [][]byte
		for _, t := range f.locals {
			ls = append(ls, []byte{0x01, t})
		}
		body = append(body, vec(ls)...)
		body = append(body, f.body...)
		body = append(body, 0x0b)
		items = append(items, append(uleb(uint64(len(body))), body...))
	}
	out = append(out, section(10, vec(items))...)
	if len(m.data) > 0 {
		items = nil
		for _, d := range m.data {
			b := []byte{0x00, 0x41}
			b = append(b, sleb(int64(d.offset))...)
			b = append(b, 0x0b)
			b = append(b, uleb(uint64(len(d.bytes)))...)
			b = append(b, d.bytes...)
			items = append(items, b)
		}
		out = append(out, section(11, vec(items))...)
	}
	return out
}

// instruction helpers
func i32c(v int32) []byte { return append([]byte{0x41}, sleb(int64(v))...) }
func i64c(v int64) []byte { return append([]byte{0x42}, sleb(v)...) }
func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	opLoopForever = []byte{0x03, 0x40, 0x0c, 0x00, 0x0b} // loop br 0 end
	opUnreachable = []byte{0x00}
	opDrop        = []byte{0x1a}
	opI64Eq       = []byte{0x51}
	opMemGrow     = []byte{0x40, 0x00}
	opI32Eq       = []byte{0x46}
)

func opCall(i int) []byte { return append([]byte{0x10}, uleb(uint64(i))...) }

// ifI64 emits: if (result i64) then else end
func ifI64(then, els []byte) []byte {
	return cat([]byte{0x04, tI64}, then, []byte{0x05}, els, []byte{0x0b})
}

func packed(ptr, n int) int64 { return int64(ptr)<<32 | int64(n) }

// abiModule builds a module with standard ABI exports whose csd_call body is
// callBody (signature (i32,i32,i32,i32)->i64). Function indexes: imports
// first, then alloc, free, call.
func abiModule(imports []wImport, callBody []byte, data []wData) []byte {
	types := []wFuncType{
		{params: []byte{tI32}, results: []byte{tI32}},                   // 0 alloc
		{params: []byte{tI32, tI32}},                                    // 1 free
		{params: []byte{tI32, tI32, tI32, tI32}, results: []byte{tI64}}, // 2 call
		{params: []byte{tI32, tI32}, results: []byte{tI64}},             // 3 host fn
	}
	for i := range imports {
		imports[i].typ = 3
	}
	n := len(imports)
	m := wModule{
		types:   types,
		imports: imports,
		funcs: []wFunc{
			{typ: 0, body: i32c(4096)}, // csd_alloc: always offset 4096
			{typ: 1, body: nil},        // csd_free: nop
			{typ: 2, body: callBody},
		},
		memMin:  1,
		exports: []wExport{{"memory", 2, 0}, {"csd_alloc", 0, n}, {"csd_free", 0, n + 1}, {"csd_call", 0, n + 2}},
		data:    data,
	}
	return m.encode()
}

func okEnvelopeModule(result string) []byte {
	js := []byte(`{"result":` + result + `}`)
	return abiModule(nil, i64c(packed(256, len(js))), []wData{{256, js}})
}

// initModule is an ABI module with an _initialize export that traps when
// trap is set (fails at instantiation, not at compile).
func initModule(trap bool, result string) []byte {
	js := []byte(`{"result":` + result + `}`)
	initBody := []byte(nil)
	if trap {
		initBody = opUnreachable
	}
	m := wModule{
		types: []wFuncType{
			{params: []byte{tI32}, results: []byte{tI32}},
			{params: []byte{tI32, tI32}},
			{params: []byte{tI32, tI32, tI32, tI32}, results: []byte{tI64}},
			{},
		},
		funcs: []wFunc{
			{typ: 0, body: i32c(4096)},
			{typ: 1},
			{typ: 2, body: i64c(packed(256, len(js)))},
			{typ: 3, body: initBody},
		},
		memMin:  1,
		exports: []wExport{{"memory", 2, 0}, {"csd_alloc", 0, 0}, {"csd_free", 0, 1}, {"csd_call", 0, 2}, {"_initialize", 0, 3}},
		data:    []wData{{256, js}},
	}
	return m.encode()
}
