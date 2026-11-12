package agentedit

import (
	"os"

	"gopkg.in/yaml.v3"
)

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

func mutate(path string, change func(map[string]any)) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(body, &root); err != nil {
		return err
	}
	change(root)
	out, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}
