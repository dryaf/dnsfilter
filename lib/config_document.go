package lib

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// Check the syntax tree before decoding typed slices. YAML null would
// otherwise be indistinguishable from an omitted, inherited dashboard ACL.
func checkConfigDocument(data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return errors.New("expected exactly one YAML configuration document")
	}
	return checkAccessLists(&root)
}

func unalias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func checkAccessLists(n *yaml.Node) error {
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 1 && unalias(n.Content[i-1]).Value == "allowed_clients" {
			list := unalias(child)
			if list.Kind != yaml.SequenceNode {
				return fmt.Errorf("line %d: allowed_clients requires a list of CIDRs. Use [] for an empty list", child.Line)
			}
			for _, entry := range list.Content {
				if unalias(entry).ShortTag() != "!!str" {
					return fmt.Errorf("line %d: expected a CIDR in allowed_clients", entry.Line)
				}
			}
		}
		if err := checkAccessLists(child); err != nil {
			return err
		}
	}
	return nil
}
