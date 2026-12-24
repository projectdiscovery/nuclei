package techgraph

import (
	"reflect"
	"testing"
)

func testGraph() *Graph {
	return &Graph{
		Techs: map[string]*Tech{
			"wordpress": {ID: "wordpress", Product: "wordpress", Aliases: []string{"wordpress"},
				Templates: []TemplateRef{{ID: "wp-cve-1"}, {ID: "wp-plugin-1", Source: "platform"}}},
			"atlassian:confluence": {ID: "atlassian:confluence", Product: "confluence", Aliases: []string{"confluence"},
				Templates: []TemplateRef{{ID: "confluence-cve-1"}}},
		},
		Baseline: []BaselineEntry{
			{ID: "git-config", Tier: TierBalanced},
			{ID: "noisy-osinty", Tier: TierThorough},
		},
		Synonyms: map[string]string{"aem": "adobe:experience_manager"},
	}
}

func TestResolve(t *testing.T) {
	s := NewSelector(testGraph())
	tech, unres := s.Resolve([]string{"WordPress", "confluence", "php", "cve"})
	if len(tech) != 2 {
		t.Fatalf("want 2 techs, got %v", tech)
	}
	if len(unres) != 1 || unres[0] != "php" {
		t.Fatalf("want [php] unresolved, got %v", unres)
	}
}

func TestFireSetTiers(t *testing.T) {
	s := NewSelector(testGraph())
	techs := []string{"wordpress"}

	lean := s.FireSet(TierLean, techs)
	if want := []string{"wp-cve-1", "wp-plugin-1"}; !reflect.DeepEqual(lean, want) {
		t.Fatalf("lean: want %v, got %v", want, lean)
	}
	bal := s.FireSet(TierBalanced, techs)
	if want := []string{"git-config", "wp-cve-1", "wp-plugin-1"}; !reflect.DeepEqual(bal, want) {
		t.Fatalf("balanced: want %v, got %v", want, bal)
	}
	tho := s.FireSet(TierThorough, techs)
	if want := []string{"git-config", "noisy-osinty", "wp-cve-1", "wp-plugin-1"}; !reflect.DeepEqual(tho, want) {
		t.Fatalf("thorough: want %v, got %v", want, tho)
	}
}

func TestNormalizeTier(t *testing.T) {
	for in, want := range map[string]Tier{"lean": TierLean, " THOROUGH ": TierThorough, "": TierBalanced, "x": TierBalanced} {
		if got := NormalizeTier(in); got != want {
			t.Fatalf("NormalizeTier(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseTier(t *testing.T) {
	if _, err := ParseTier("not-a-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	got, err := ParseTier(" Lean ")
	if err != nil || got != TierLean {
		t.Fatalf("ParseTier(Lean)=%q %v", got, err)
	}
}

func TestAbsentDependents(t *testing.T) {
	s := NewSelector(testGraph())
	candidates := []Candidate{
		{ID: "new-wp", Tags: []string{"wordpress"}, Category: "cves"},
		{ID: "ambiguous", Tags: []string{"wordpress", "confluence"}, Category: "cves"},
		{ID: "fuzzed", Tags: []string{"wordpress"}, Category: "fuzzing"},
		{ID: "wp-cve-1", Tags: []string{"wordpress"}, Category: "cves"},
		{ID: "short", Tags: []string{"wp"}, Category: "cves"},
		{ID: "other-tech", Tags: []string{"wordpress"}, Category: "cves"},
	}
	got := s.AbsentDependents([]string{"wordpress"}, candidates[:5])
	if want := []string{"new-wp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	if got := s.AbsentDependents([]string{"atlassian:confluence"}, candidates[5:]); len(got) != 0 {
		t.Fatalf("wordpress tag must not attach to confluence, got %v", got)
	}
	if got := s.AbsentDependents([]string{"wordpress"}, []Candidate{{ID: "no-path", Tags: []string{"wordpress"}}}); len(got) != 0 {
		t.Fatalf("unknown category must not be added, got %v", got)
	}
}

// A vendor with several products must not resolve to whichever product claimed
// its name first: an "Apache HTTP Server" target is not Tomcat.
func TestResolveVendorWithSeveralProducts(t *testing.T) {
	g := &Graph{
		Techs: map[string]*Tech{
			"apache:tomcat":      {ID: "apache:tomcat", Vendor: "apache", Product: "tomcat", Aliases: []string{"tomcat", "apache"}},
			"apache:http_server": {ID: "apache:http_server", Vendor: "apache", Product: "http_server", Aliases: []string{"http_server", "apache"}},
			"oracle:mysql":       {ID: "oracle:mysql", Vendor: "oracle", Product: "mysql", Aliases: []string{"mysql", "oracle"}},
			"jenkins":            {ID: "jenkins", Vendor: "jenkins", Product: "jenkins"},
			"jenkins:git":        {ID: "jenkins:git", Vendor: "jenkins", Product: "git"},
			"jenkins:script":     {ID: "jenkins:script", Vendor: "jenkins", Product: "script"},
		},
		Synonyms: map[string]string{"apache": "apache:tomcat", "jenkins": "jenkins:git", "oracle": "oracle:mysql"},
	}
	s := NewSelector(g)
	techs, unres := s.Resolve([]string{"apache", "http", "server"})
	if len(techs) != 0 || !reflect.DeepEqual(unres, []string{"apache"}) {
		t.Fatalf("apache: want no tech and [apache] unresolved, got %v %v", techs, unres)
	}
	if techs, _ := s.Resolve([]string{"tomcat"}); !reflect.DeepEqual(techs, []string{"apache:tomcat"}) {
		t.Fatalf("tomcat: got %v", techs)
	}
	if techs, _ := s.Resolve([]string{"jenkins"}); !reflect.DeepEqual(techs, []string{"jenkins"}) {
		t.Fatalf("jenkins must resolve to its own node, got %v", techs)
	}
	// a vendor with one product still names it
	if techs, _ := s.Resolve([]string{"oracle"}); !reflect.DeepEqual(techs, []string{"oracle:mysql"}) {
		t.Fatalf("oracle: got %v", techs)
	}
}

// Products and platforms listed among the generic tokens are not dropped.
func TestResolveProductSignals(t *testing.T) {
	g := &Graph{Techs: map[string]*Tech{
		"memcached": {ID: "memcached", Product: "memcached", Templates: []TemplateRef{{ID: "memcached-cve"}}},
		"windows":   {ID: "windows", Product: "windows", Templates: []TemplateRef{{ID: "windows-cve"}}},
	}}
	techs, unres := NewSelector(g).Resolve([]string{"memcached", "windows", "docker", "linux", "kubernetes", "cve"})
	if want := []string{"memcached", "windows"}; !reflect.DeepEqual(techs, want) {
		t.Fatalf("techs: want %v, got %v", want, techs)
	}
	if want := []string{"docker", "kubernetes", "linux", "memcached", "windows"}; !reflect.DeepEqual(unres, want) {
		t.Fatalf("unresolved: want %v, got %v", want, unres)
	}
}

// A technology whose node carries no templates falls back to tag overlap.
func TestResolveEmptyNodeFallsBackToTag(t *testing.T) {
	g := &Graph{Techs: map[string]*Tech{
		"nginx": {ID: "nginx", Vendor: "nginx", Product: "nginx", Aliases: []string{"nginx"}},
	}, Synonyms: map[string]string{"nginx": "nginx"}}
	techs, unres := NewSelector(g).Resolve([]string{"nginx"})
	if want := []string{"nginx"}; !reflect.DeepEqual(techs, want) {
		t.Fatalf("techs: want %v, got %v", want, techs)
	}
	if want := []string{"nginx"}; !reflect.DeepEqual(unres, want) {
		t.Fatalf("unresolved: want %v, got %v", want, unres)
	}
}

// The embedded artifact must load and resolve the signals of common targets.
func TestEmbeddedGraphResolvesCommonTargets(t *testing.T) {
	g, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	s := NewSelector(g)
	if techs, _ := s.Resolve([]string{"wordpress"}); !reflect.DeepEqual(techs, []string{"wordpress"}) {
		t.Fatalf("wordpress: got %v", techs)
	}
	if techs, unres := s.Resolve([]string{"apache", "http", "server"}); len(techs) != 0 || !reflect.DeepEqual(unres, []string{"apache"}) {
		t.Fatalf("apache http server: got %v %v", techs, unres)
	}
	if techs, unres := s.Resolve([]string{"nginx"}); !reflect.DeepEqual(techs, []string{"nginx"}) || !reflect.DeepEqual(unres, []string{"nginx"}) {
		t.Fatalf("nginx: got %v %v", techs, unres)
	}
	if techs, unres := s.Resolve([]string{"windows", "linux", "memcached"}); !reflect.DeepEqual(techs, []string{"linux:linux_kernel", "memcached", "microsoft:windows"}) || len(unres) != 3 {
		t.Fatalf("platforms: got %v %v", techs, unres)
	}
}
