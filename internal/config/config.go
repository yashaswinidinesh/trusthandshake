package config

import (
	"fmt"
	"log"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Contact struct {
	Name              string `yaml:"name"`
	Title             string `yaml:"title"`
	Email             string `yaml:"email"`
	Phone             string `yaml:"phone"`
	Website           string `yaml:"website"`
	LinkedIn          string `yaml:"linkedin"`
	PhotoPath         string `yaml:"photo_path"`
	Intro             string `yaml:"introduction"`
	CardReadyHeading  string `yaml:"card_ready_heading"`
}

type Config struct {
	Contact        Contact
	BaseURL        string
	AdminPassword  string
	DefaultTTLDays int
	TTLOptions     []int
	DataDir        string
	Port           string
}

func Load() (*Config, error) {
	log.Println("[CONFIG] Loading configuration...")

	cfg := &Config{
		DefaultTTLDays: 3,
		TTLOptions:    []int{1, 2, 3, 10, 15, 30},
		DataDir:        getEnv("DATA_DIR", "/data"),
		Port:           getEnv("PORT", "8089"),
		BaseURL:        getEnv("BASE_URL", "https://me.villatux.com"),
		AdminPassword:  getEnv("ADMIN_PASSWORD", ""),
	}

	log.Printf("[CONFIG] DATA_DIR: %s", cfg.DataDir)
	log.Printf("[CONFIG] PORT: %s", cfg.Port)
	log.Printf("[CONFIG] BASE_URL: %s", cfg.BaseURL)
	log.Printf("[CONFIG] ADMIN_PASSWORD: %s", maskPassword(cfg.AdminPassword))

	// Load TTL options from env if provided
	if ttlStr := getEnv("TTL_OPTIONS", ""); ttlStr != "" {
		cfg.TTLOptions = parseTTLOptions(ttlStr)
		log.Printf("[CONFIG] TTL_OPTIONS: %v", cfg.TTLOptions)
	}

	// Parse default TTL
	if ttlStr := getEnv("DEFAULT_TTL_DAYS", ""); ttlStr != "" {
		fmt.Sscanf(ttlStr, "%d", &cfg.DefaultTTLDays)
		log.Printf("[CONFIG] DEFAULT_TTL_DAYS: %d", cfg.DefaultTTLDays)
	}

	// Load config.yaml
	configPath := cfg.DataDir + "/config.yaml"
	log.Printf("[CONFIG] Loading config.yaml from: %s", configPath)
	configYAML, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config.yaml: %w", err)
	}

	if err := yaml.Unmarshal(configYAML, &cfg.Contact); err != nil {
		return nil, fmt.Errorf("failed to parse config.yaml: %w", err)
	}

	// Override with environment variables if set
	if name := getEnv("CONTACT_NAME", ""); name != "" {
		cfg.Contact.Name = name
	}
	if title := getEnv("CONTACT_TITLE", ""); title != "" {
		cfg.Contact.Title = title
	}
	if email := getEnv("CONTACT_EMAIL", ""); email != "" {
		cfg.Contact.Email = email
	}
	if phone := getEnv("CONTACT_PHONE", ""); phone != "" {
		cfg.Contact.Phone = phone
	}
	if website := getEnv("CONTACT_WEBSITE", ""); website != "" {
		cfg.Contact.Website = website
	}
	if linkedin := getEnv("CONTACT_LINKEDIN", ""); linkedin != "" {
		cfg.Contact.LinkedIn = linkedin
	}
	if photoPath := getEnv("CONTACT_PHOTO_PATH", ""); photoPath != "" {
		cfg.Contact.PhotoPath = photoPath
	}
	if intro := getEnv("CONTACT_INTRO", ""); intro != "" {
		cfg.Contact.Intro = intro
	}
	if heading := getEnv("CONTACT_CARD_READY_HEADING", ""); heading != "" {
		cfg.Contact.CardReadyHeading = heading
	}

	// Set default heading if not provided
	if cfg.Contact.CardReadyHeading == "" {
		cfg.Contact.CardReadyHeading = "Contact Card Ready"
	}

	log.Printf("[CONFIG] Contact: %s <%s>", cfg.Contact.Name, cfg.Contact.Email)
	log.Printf("[CONFIG] Title: %s", cfg.Contact.Title)
	log.Printf("[CONFIG] Photo path: %s", cfg.Contact.PhotoPath)
	log.Printf("[CONFIG] Card ready heading: %s", cfg.Contact.CardReadyHeading)

	if cfg.AdminPassword == "" {
		return nil, fmt.Errorf("ADMIN_PASSWORD environment variable is required")
	}

	log.Println("[CONFIG] Configuration loaded successfully")
	return cfg, nil
}

func maskPassword(pwd string) string {
	if pwd == "" {
		return "(not set)"
	}
	// Never include any characters from the configured password in logs.
	return "(set)"
}

func getEnv(key, defaultValue string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return defaultValue
}

func parseTTLOptions(s string) []int {
	parts := strings.Split(s, ",")
	var result []int
	for _, p := range parts {
		var i int
		if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &i); err == nil {
			result = append(result, i)
		}
	}
	return result
}
