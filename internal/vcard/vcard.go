package vcard

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/villatux/share-contact/internal/config"
)

func GenerateVCard(cfg *config.Config) (string, error) {
	var photoData string
	if cfg.Contact.PhotoPath != "" {
		photoPath := cfg.Contact.PhotoPath
		if !filepath.IsAbs(photoPath) {
			photoPath = filepath.Join(cfg.DataDir, cfg.Contact.PhotoPath)
		}

		photoBytes, err := os.ReadFile(photoPath)
		if err == nil {
			photoData = base64.StdEncoding.EncodeToString(photoBytes)
		}
	}

	// vCard 3.0 format
	vcard := "BEGIN:VCARD\r\n"
	vcard += "VERSION:3.0\r\n"
	vcard += fmt.Sprintf("FN:%s\r\n", cfg.Contact.Name)
	vcard += fmt.Sprintf("N:%s;;;;\r\n", cfg.Contact.Name)

	if cfg.Contact.Title != "" {
		vcard += fmt.Sprintf("TITLE:%s\r\n", cfg.Contact.Title)
	}

	if cfg.Contact.Email != "" {
		vcard += fmt.Sprintf("EMAIL;TYPE=INTERNET:%s\r\n", cfg.Contact.Email)
	}

	if cfg.Contact.Phone != "" {
		vcard += fmt.Sprintf("TEL;TYPE=VOICE:%s\r\n", cfg.Contact.Phone)
	}

	if cfg.Contact.Website != "" {
		vcard += fmt.Sprintf("URL:%s\r\n", cfg.Contact.Website)
	}

	if cfg.Contact.LinkedIn != "" {
		vcard += fmt.Sprintf("URL;TYPE=LINKEDIN:%s\r\n", cfg.Contact.LinkedIn)
	}

	if photoData != "" {
		vcard += fmt.Sprintf("PHOTO;ENCODING=BASE64;TYPE=JPEG:data:image/jpeg;base64,%s\r\n", photoData)
	}

	vcard += "END:VCARD\r\n"

	return vcard, nil
}

func EscapeVCardName(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, ",", "\\,")
	s = strings.ReplaceAll(s, ";", "\\;")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}
