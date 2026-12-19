package qr

import (
    "bytes"
    "crypto/sha256"
    "encoding/base64"
    "fmt"
    "image/png"
    "testing"

    "github.com/makiuchi-d/gozxing"
    qrdecoder "github.com/makiuchi-d/gozxing/qrcode"
)

func TestInvitationQRUniformModules(t *testing.T) {
    for i := 0; i < 24; i++ {
        token := sha256.Sum256([]byte(fmt.Sprintf("synthetic-qr-fixture-%d", i)))
        destination := "https://trust.example.test/trust/members/join/" + base64.RawURLEncoding.EncodeToString(token[:])
        encoded, err := GenerateInvitationQRCodeBase64(destination)
        if err != nil { t.Fatal(err) }
        raw, err := base64.StdEncoding.DecodeString(encoded)
        if err != nil { t.Fatal(err) }
        img, err := png.Decode(bytes.NewReader(raw))
        if err != nil { t.Fatal(err) }
        width := img.Bounds().Dx()
        if width != img.Bounds().Dy() || width % 8 != 0 {
            t.Fatalf("fixture %d: expected square image with uniform module scale", i)
        }
        bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
        if err != nil { t.Fatal(err) }
        decoded, err := qrdecoder.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
        if err != nil { t.Fatalf("fixture %d: independent digital QR decode failed: %v", i, err) }
        if decoded.GetText() != destination { t.Fatalf("fixture %d: destination mismatch", i) }
    }
}
