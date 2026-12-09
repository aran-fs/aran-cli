package client

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"
	"sync"
)

var (
	iconOnce     sync.Once
	iconPNGBytes []byte
	iconICOBytes []byte
)

// TrayIconBytes returns ICO bytes on Windows and PNG bytes on macOS/Linux.
func TrayIconBytes() []byte {
	iconOnce.Do(buildTrayIcons)
	if runtime.GOOS == "windows" {
		return iconICOBytes
	}
	return iconPNGBytes
}

// TrayIconPNG returns the 32x32 RGBA PNG icon bytes.
func TrayIconPNG() []byte {
	iconOnce.Do(buildTrayIcons)
	return iconPNGBytes
}

// TrayIconICO returns a valid 32x32 RGBA ICO (PNG-in-ICO) for Windows.
func TrayIconICO() []byte {
	iconOnce.Do(buildTrayIcons)
	return iconICOBytes
}

func buildTrayIcons() {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	// Draw rounded-square gradient background (#4f7cff -> #7c5cff)
	const radius = 7.0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			alpha := roundedRectAlpha(float64(x)+0.5, float64(y)+0.5, size, size, radius)
			if alpha <= 0 {
				continue
			}
			t := float64(x+y) / float64(2*size)
			r := uint8(79 + t*(124-79))
			g := uint8(124 + t*(92-124))
			b := uint8(255)
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: uint8(alpha * 255)})
		}
	}

	// Draw crisp white geometric "A" glyph
	white := color.NRGBA{R: 255, G: 255, B: 255, A: 255}
	drawThickLine(img, 16, 6.5, 8.5, 25.0, 2.3, white)
	drawThickLine(img, 16, 6.5, 23.5, 25.0, 2.3, white)
	drawThickLine(img, 11.2, 19.2, 20.8, 19.2, 2.1, white)

	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)
	iconPNGBytes = pngBuf.Bytes()

	// Wrap 32x32 PNG into a valid Windows ICO container (22-byte header + PNG payload)
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1)) // type = ICO
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1)) // count = 1
	ico.WriteByte(size)                                    // width
	ico.WriteByte(size)                                    // height
	ico.WriteByte(0)                                       // colorCount
	ico.WriteByte(0)                                       // reserved
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1)) // planes
	_ = binary.Write(&ico, binary.LittleEndian, uint16(32))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(len(iconPNGBytes)))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(22))
	ico.Write(iconPNGBytes)
	iconICOBytes = ico.Bytes()
}

func roundedRectAlpha(x, y, w, h, r float64) float64 {
	cx := math.Max(r, math.Min(w-r, x))
	cy := math.Max(r, math.Min(h-r, y))
	dx := x - cx
	dy := y - cy
	dist := math.Hypot(dx, dy) - r
	if dist <= -0.5 {
		return 1
	}
	if dist >= 0.5 {
		return 0
	}
	return 0.5 - dist
}

func drawThickLine(img *image.NRGBA, x0, y0, x1, y1, thickness float64, c color.NRGBA) {
	half := thickness / 2.0
	b := img.Bounds()
	vx, vy := x1-x0, y1-y0
	segLen2 := vx*vx + vy*vy
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			px, py := float64(x)+0.5, float64(y)+0.5
			t := ((px-x0)*vx + (py-y0)*vy) / segLen2
			if t < 0 {
				t = 0
			} else if t > 1 {
				t = 1
			}
			dx := px - (x0 + t*vx)
			dy := py - (y0 + t*vy)
			dist := math.Hypot(dx, dy) - half
			if dist < 0.75 {
				cov := math.Max(0, math.Min(1, 0.75-dist))
				blendPixel(img, x, y, c, cov)
			}
		}
	}
}

func blendPixel(img *image.NRGBA, x, y int, src color.NRGBA, cov float64) {
	dst := img.NRGBAAt(x, y)
	a := (float64(src.A) / 255.0) * cov
	inv := 1.0 - a
	outR := uint8(float64(src.R)*a + float64(dst.R)*inv)
	outG := uint8(float64(src.G)*a + float64(dst.G)*inv)
	outB := uint8(float64(src.B)*a + float64(dst.B)*inv)
	outA := uint8(math.Min(255, float64(dst.A)+a*255))
	img.SetNRGBA(x, y, color.NRGBA{R: outR, G: outG, B: outB, A: outA})
}
