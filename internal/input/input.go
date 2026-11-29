package input

import (
	"encoding/json"
	"io"
)

type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	CPE     string `json:"cpe"`
}

type imprintResult struct {
	Target       string `json:"target"`
	Technologies []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		CPE     string `json:"cpe"`
	} `json:"technologies"`
}

func FromImprint(reader io.Reader) ([]Component, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	var results []imprintResult
	if err := json.Unmarshal(data, &results); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var components []Component
	for _, result := range results {
		for _, tech := range result.Technologies {
			if tech.CPE == "" || tech.Version == "" {
				continue
			}
			key := tech.CPE + "@" + tech.Version
			if seen[key] {
				continue
			}
			seen[key] = true
			components = append(components, Component{
				Name:    tech.Name,
				Version: tech.Version,
				CPE:     tech.CPE,
			})
		}
	}
	return components, nil
}
