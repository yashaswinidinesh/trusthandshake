package qr

import (
	"encoding/base64"

	qrcode "github.com/skip2/go-qrcode"
)

func GenerateQRCode(url string) ([]byte, error) {
	qr, err := qrcode.New(url, qrcode.High)
	if err != nil {
		return nil, err
	}

	qr.DisableBorder = true
	img, err := qr.PNG(300)
	if err != nil {
		return nil, err
	}

	return img, nil
}

func GenerateQRCodeBase64(url string) (string, error) {
	img, err := GenerateQRCode(url)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(img), nil
}

// GenerateInvitationQRCodeBase64 includes the QR quiet zone for reliable
// scanning from another phone. Legacy cards retain their existing styling.
func GenerateInvitationQRCodeBase64(url string) (string, error) {
	code, err := qrcode.New(url, qrcode.High)
	if err != nil {
		return "", err
	}
	code.DisableBorder = false
	// Render each module at an integer pixel scale to avoid uneven sampling
	// at fixed image dimensions. The quiet zone remains part of the PNG.
	img, err := code.PNG(-8)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(img), nil
}

func GenerateQRCodeDataURI(url string) (string, error) {
	b64, err := GenerateQRCodeBase64(url)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + b64, nil
}
