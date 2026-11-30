package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"
)

// Classic RIFF AVI with a single MJPEG stream. All sizes are bounded below 1 GiB.
type aviWriter struct {
	f                                                         *os.File
	width, height                                             int
	riff, movi, moviBase, us, total, rate, length, max1, max2 int64
	idx                                                       []aviIndex
	max                                                       uint32
	err                                                       error
}
type aviIndex struct{ off, size uint32 }

func (a *aviWriter) pos() int64 {
	p, e := a.f.Seek(0, io.SeekCurrent)
	if e != nil && a.err == nil {
		a.err = e
	}
	return p
}
func (a *aviWriter) raw(b []byte) {
	if a.err != nil {
		return
	}
	n, e := a.f.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	a.err = e
}
func (a *aviWriter) tag(s string)       { a.raw([]byte(s)) }
func (a *aviWriter) u(v uint32)         { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); a.raw(b[:]) }
func (a *aviWriter) zeros(n int)        { a.raw(make([]byte, n)) }
func (a *aviWriter) placeholder() int64 { p := a.pos(); a.u(0); return p }
func (a *aviWriter) patch(p int64, v uint32) {
	if a.err != nil {
		return
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	n, e := a.f.WriteAt(b[:], p)
	if e == nil && n != 4 {
		e = io.ErrShortWrite
	}
	a.err = e
}
func (a *aviWriter) list(kind string) int64 {
	a.tag("LIST")
	p := a.placeholder()
	a.tag(kind)
	return p
}
func (a *aviWriter) end(p int64) { a.patch(p, uint32(a.pos()-p-4)) }
func newAVI(f *os.File, w, h int) (*aviWriter, error) {
	if w < 1 || h < 1 || w > 4096 || h > 4096 {
		return nil, fmt.Errorf("unsupported dimensions")
	}
	a := &aviWriter{f: f, width: w, height: h}
	a.tag("RIFF")
	a.riff = a.placeholder()
	a.tag("AVI ")
	hd := a.list("hdrl")
	a.tag("avih")
	a.u(56)
	a.us = a.placeholder()
	a.u(0)
	a.u(0)
	a.u(0x10)
	a.total = a.placeholder()
	a.u(0)
	a.u(1)
	a.max1 = a.placeholder()
	a.u(uint32(w))
	a.u(uint32(h))
	a.zeros(16)
	st := a.list("strl")
	a.tag("strh")
	a.u(56)
	a.tag("vids")
	a.tag("MJPG")
	a.u(0)
	a.u(0)
	a.u(0)
	a.u(1000)
	a.rate = a.placeholder()
	a.u(0)
	a.length = a.placeholder()
	a.max2 = a.placeholder()
	a.u(0xffffffff)
	a.u(0)
	a.u(0)
	a.u(uint32(w) | uint32(h)<<16)
	a.tag("strf")
	a.u(40)
	a.u(40)
	a.u(uint32(w))
	a.u(uint32(h))
	a.u(24<<16 | 1)
	a.tag("MJPG")
	a.u(uint32(w * h * 3))
	a.zeros(16)
	a.end(st)
	a.end(hd)
	a.movi = a.list("movi")
	a.moviBase = a.movi + 4
	return a, a.err
}
func (a *aviWriter) add(j []byte) error {
	if len(j) == 0 || len(j) > 32<<20 {
		return fmt.Errorf("invalid JPEG size")
	}
	if a.pos()+int64(len(j))+int64(len(a.idx)+1)*16+32 > 1<<30 {
		return fmt.Errorf("recording size limit reached")
	}
	off := a.pos() - a.moviBase
	a.tag("00dc")
	a.u(uint32(len(j)))
	a.raw(j)
	if len(j)%2 == 1 {
		a.zeros(1)
	}
	if a.err == nil {
		a.idx = append(a.idx, aviIndex{uint32(off), uint32(len(j))})
		if uint32(len(j)) > a.max {
			a.max = uint32(len(j))
		}
	}
	return a.err
}
func (a *aviWriter) finish(d time.Duration) error {
	a.end(a.movi)
	a.tag("idx1")
	a.u(uint32(len(a.idx) * 16))
	for _, i := range a.idx {
		a.tag("00dc")
		a.u(0x10)
		a.u(i.off)
		a.u(i.size)
	}
	a.end(a.riff)
	n := uint32(len(a.idx))
	fps := 2.0
	if n > 1 && d > 0 {
		fps = float64(n-1) / d.Seconds()
	}
	if fps < 0.01 {
		fps = .01
	}
	if fps > 30 {
		fps = 30
	}
	a.patch(a.us, uint32(1e6/fps+.5))
	a.patch(a.rate, uint32(fps*1000+.5))
	a.patch(a.total, n)
	a.patch(a.length, n)
	a.patch(a.max1, a.max)
	a.patch(a.max2, a.max)
	if a.err != nil {
		return a.err
	}
	return a.f.Sync()
}
