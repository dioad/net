package authz

// NetworkACLConfig describes the configuration for network-based access control.
type NetworkACLConfig struct {
	AllowedNets    []string `json:"allow,omitzero"   desc:"CIDR ranges that are allowed" mapstructure:"allow"`
	DeniedNets     []string `json:"deny,omitzero"    desc:"CIDR ranges that are denied" mapstructure:"deny"`
	AllowByDefault bool     `json:"allow_by_default" desc:"allow addresses that match neither list" mapstructure:"allow-by-default"`
}
