package authz

// NetworkACLConfig describes the configuration for network-based access control.
type NetworkACLConfig struct {
	AllowedNets    []string `desc:"CIDR ranges that are allowed"            json:"allow,omitzero"   mapstructure:"allow"`
	DeniedNets     []string `desc:"CIDR ranges that are denied"             json:"deny,omitzero"    mapstructure:"deny"`
	AllowByDefault bool     `desc:"allow addresses that match neither list" json:"allow_by_default" mapstructure:"allow-by-default"`
}
