package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// SaveConfigPreserveCommentsProxxSection saves cfg like SaveConfigPreserveComments, after first
// pruning proxx.<section> in the file down to the keys cfg still renders. The generic merge only
// adds and updates keys, so a field cleared to its omitempty zero value (an emptied key list, a
// removed base-url or alias) would otherwise survive the save. Comments on surviving nodes are
// kept. It is one locked write, like SaveConfigPreserveComments.
func SaveConfigPreserveCommentsProxxSection(configFile string, cfg *Config, migrateV8 bool, section string) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	var migrated *Config
	var commented []ArchivedV8Section
	err := withConfigFile(configFile, configWrite, func(file *lockedConfigFile) error {
		data := file.snapshot.data
		pruned, errPrune := pruneProxxSection(data, cfg, section)
		if errPrune != nil {
			return errPrune
		}
		rendered, cfgAfter, sections, errRender := renderConfigSave(pruned, cfg, migrateV8)
		if errRender != nil {
			return errRender
		}
		if _, errWrite := file.replace(rendered); errWrite != nil {
			return errWrite
		}
		migrated, commented = cfgAfter, sections
		return nil
	})
	if err != nil {
		return err
	}
	WarnUnrecognizedV8Sections(commented)
	if migrated != nil {
		cfg.OAuthOnlyFields = migrated.OAuthOnlyFields
	}
	return nil
}

func pruneProxxSection(data []byte, cfg *Config, section string) ([]byte, error) {
	docs, err := decodeConfigStream(data)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 || len(docs[0].Content) == 0 || docs[0].Content[0].Kind != yaml.MappingNode {
		return data, nil
	}
	root := docs[0].Content[0]
	proxxIdx := findMapKeyIndex(root, "proxx")
	if proxxIdx < 0 || proxxIdx+1 >= len(root.Content) || root.Content[proxxIdx+1].Kind != yaml.MappingNode {
		return data, nil
	}
	proxxNode := root.Content[proxxIdx+1]
	sectionIdx := findMapKeyIndex(proxxNode, section)
	if sectionIdx < 0 || sectionIdx+1 >= len(proxxNode.Content) {
		return data, nil
	}

	rendered, err := yaml.Marshal(cfg.Proxx)
	if err != nil {
		return nil, err
	}
	var generated yaml.Node
	if err = yaml.Unmarshal(rendered, &generated); err != nil {
		return nil, err
	}
	var want *yaml.Node
	if len(generated.Content) > 0 && generated.Content[0].Kind == yaml.MappingNode {
		if idx := findMapKeyIndex(generated.Content[0], section); idx >= 0 && idx+1 < len(generated.Content[0].Content) {
			want = generated.Content[0].Content[idx+1]
		}
	}
	if want == nil {
		removeMapKey(proxxNode, section)
	} else {
		pruneNodeToGenerated(proxxNode.Content[sectionIdx+1], want)
	}
	return encodeConfigDocument(docs[0], data, docs)
}

// pruneNodeToGenerated removes mapping keys of dst that src lacks, recursively, and truncates
// sequences to src's length. Values themselves are left for the regular merge.
func pruneNodeToGenerated(dst, src *yaml.Node) {
	if dst == nil || src == nil || dst.Kind != src.Kind {
		return
	}
	switch dst.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(dst.Content); {
			key := dst.Content[i].Value
			idx := findMapKeyIndex(src, key)
			if idx < 0 {
				dst.Content = append(dst.Content[:i], dst.Content[i+2:]...)
				continue
			}
			pruneNodeToGenerated(dst.Content[i+1], src.Content[idx+1])
			i += 2
		}
	case yaml.SequenceNode:
		if len(dst.Content) > len(src.Content) {
			dst.Content = dst.Content[:len(src.Content)]
		}
		for i := range dst.Content {
			pruneNodeToGenerated(dst.Content[i], src.Content[i])
		}
	}
}
