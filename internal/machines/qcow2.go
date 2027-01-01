package machines

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// qcow2 reads the format in which most makers offer ready systems. The firewall
// reads it itself: such a file can name other files of the machine that opens it, and
// here that is refused.
type qcow2 struct {
	in      io.ReaderAt
	size    int64 // of the disk
	cluster int64
	l1      []uint64
	zstd    *zstd.Decoder
	// The last table of the second level, since clusters are read in order.
	at    uint64
	table []byte
}

var qcow2Magic = []byte("QFI\xfb")

const (
	offsetMask = 0x00fffffffffffe00
	// A disk of 64 TB with the smallest clusters would need more. Nobody makes those.
	maxL1 = 4 << 20
)

func openQcow2(in io.ReaderAt) (*qcow2, error) {
	h := make([]byte, 112)
	if n, err := in.ReadAt(h, 0); err != nil && (!errors.Is(err, io.EOF) || n < 72) {
		return nil, err
	}
	be := binary.BigEndian
	version, bits := be.Uint32(h[4:]), be.Uint32(h[20:])
	q := &qcow2{in: in, size: int64(be.Uint64(h[24:])), cluster: 1 << bits}
	switch {
	case !bytes.Equal(h[:4], qcow2Magic):
		return nil, errors.New("this is not a qcow2 file")
	case version != 2 && version != 3:
		return nil, fmt.Errorf("version %d of qcow2 is not known", version)
	case be.Uint64(h[8:]) != 0:
		return nil, errors.New("this image needs another one below it, so it is not complete")
	case bits < 9 || bits > 21 || q.size <= 0 || q.size > maxDisk:
		return nil, errBroken
	case be.Uint32(h[32:]) != 0:
		return nil, errors.New("this image is encrypted")
	}
	if version == 3 {
		// 1: not closed well, which only concerns the counters. 8: another compression.
		if f := be.Uint64(h[72:]); f&^(1|8) != 0 {
			return nil, errors.New("this image keeps its data in another file, or uses something else that is not known here")
		} else if f&8 != 0 {
			if be.Uint32(h[100:]) < 105 || h[104] > 1 {
				return nil, errors.New("this image is compressed in a way that is not known here")
			}
			if h[104] == 1 {
				var err error
				if q.zstd, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20)); err != nil {
					return nil, err
				}
			}
		}
	}
	n := be.Uint32(h[36:])
	if n > maxL1 || int64(n)*q.cluster/8*q.cluster < q.size {
		return nil, errBroken
	}
	b := make([]byte, int64(n)*8)
	if _, err := in.ReadAt(b, int64(be.Uint64(h[40:])&offsetMask)); err != nil {
		return nil, errBroken
	}
	for i := range n {
		q.l1 = append(q.l1, be.Uint64(b[i*8:]))
	}
	return q, nil
}

var errBroken = errors.New("the image is damaged")

// read fills b, which has the size of a cluster, with cluster n. It reports false
// when it has only zeros.
func (q *qcow2) read(n int64, b []byte) (bool, error) {
	perTable := q.cluster / 8
	table := q.l1[n/perTable] & offsetMask
	if table == 0 {
		return false, nil
	}
	if q.at != table {
		if q.table == nil {
			q.table = make([]byte, q.cluster)
		}
		q.at = 0
		if _, err := q.in.ReadAt(q.table, int64(table)); err != nil {
			return false, errBroken
		}
		q.at = table
	}
	e := binary.BigEndian.Uint64(q.table[n%perTable*8:])
	if e&(1<<62) != 0 {
		return true, q.unpack(e, b)
	}
	from := int64(e & offsetMask)
	if from == 0 || e&1 != 0 {
		return false, nil
	}
	if k, err := q.in.ReadAt(b, from); err != nil && !errors.Is(err, io.EOF) {
		return false, err
	} else if k < len(b) {
		clear(b[k:]) // the last cluster of a file can be short
	}
	return true, nil
}

// unpack reads a compressed cluster.
func (q *qcow2) unpack(e uint64, b []byte) error {
	bits := 0
	for c := q.cluster; c > 1; c >>= 1 {
		bits++
	}
	x := 62 - (bits - 8)
	from := int64(e & (1<<x - 1))
	sectors := int64(e>>x&(1<<(62-x)-1)) + 1
	in := io.NewSectionReader(q.in, from, sectors*512-from%512)
	if q.zstd != nil {
		if err := q.zstd.Reset(in); err != nil {
			return errBroken
		}
		// After the data come other bytes up to the end of the sector.
		if _, err := io.ReadFull(q.zstd, b); err != nil {
			return errBroken
		}
		return nil
	}
	r := flate.NewReader(in)
	defer r.Close()
	if _, err := io.ReadFull(r, b); err != nil {
		return errBroken
	}
	return nil
}
