package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// pomReading reads one pom.xml of a folder: its entries sorted, and what it lists as not checked, by name.
func pomReading(t *testing.T, files map[string]string, pom string) ([]string, map[string]Component) {
	t.Helper()
	root := writeTree(t, files)
	r, err := parsePOM(filepath.Join(root, filepath.FromSlash(pom)), root)
	if err != nil {
		t.Fatal(err)
	}
	skipped := map[string]Component{}
	for _, s := range r.skipped {
		skipped[s.Name] = s
	}
	return slices.Sorted(slices.Values(r.entries)), skipped
}

// TestPOMEncodings reads a pom.xml in ISO-8859-1 or windows-1252 by its declaration, and one in UTF-16 by its
// byte order mark.
func TestPOMEncodings(t *testing.T) {
	body := "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><name>Caf\xe9 \x80</name>" +
		"<dependencies><dependency><groupId>a</groupId><artifactId>c</artifactId><version>2.0</version></dependency></dependencies></project>"
	utf16 := []byte{0xff, 0xfe}
	for _, r := range `<?xml version="1.0" encoding="UTF-16"?><project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><name>Café</name><dependencies><dependency><groupId>a</groupId><artifactId>c</artifactId><version>2.0</version></dependency></dependencies></project>` {
		utf16 = append(utf16, byte(r), byte(r>>8))
	}
	for name, raw := range map[string]string{
		"latin1":  `<?xml version="1.0" encoding="ISO-8859-1"?>` + "\n" + body,
		"cp1252":  `<?xml version="1.0" encoding="windows-1252"?>` + "\n" + body,
		"utf-16":  string(utf16),
		"unknown": `<?xml version="1.0" encoding="latin1"?>` + body,
	} {
		entries, _ := pomReading(t, map[string]string{"pom.xml": raw}, "pom.xml")
		if !slices.Equal(entries, []string{"pkg:maven/a/c@2.0"}) {
			t.Errorf("%s: %q", name, entries)
		}
	}
	p, err := decodePOM([]byte(`<?xml version="1.0" encoding="windows-1252"?>` + "<project><name>\x80\xe9</name></project>"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "€é" {
		t.Errorf("name %q", p.Name)
	}
}

// TestPOMVersionProperty: a <properties><version> entry is what ${version} gives, as in Maven; ${project.version}
// stays the project's own.
func TestPOMVersionProperty(t *testing.T) {
	entries, _ := pomReading(t, map[string]string{"pom.xml": `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>
		<properties><version>2.0</version></properties><dependencies>
		<dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.${version}</version></dependency>
		<dependency><groupId>x</groupId><artifactId>y</artifactId><version>${project.version}</version></dependency>
		</dependencies></project>`}, "pom.xml")
	if want := []string{"pkg:maven/org.apache.commons/commons-lang3@3.2.0", "pkg:maven/x/y@1"}; !slices.Equal(entries, want) {
		t.Errorf("%q, want %q", entries, want)
	}
}

// TestPOMParentVersionMismatch: a pom.xml in the folder with the parent's group and artifact but another version
// is not the parent: the parent is remote, as Maven reads it.
func TestPOMParentVersionMismatch(t *testing.T) {
	entries, skipped := pomReading(t, map[string]string{
		"pom.xml": `<project><groupId>g</groupId><artifactId>par</artifactId><version>1.0</version><properties><lv>3.1</lv></properties></project>`,
		"kid/pom.xml": `<project><parent><groupId>g</groupId><artifactId>par</artifactId><version>2.0</version></parent><artifactId>kid</artifactId>
			<dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>${lv}</version></dependency></dependencies></project>`,
	}, "kid/pom.xml")
	if len(entries) != 0 || !strings.Contains(skipped["org.apache.commons:commons-lang3"].Reason, "not defined in the folder") {
		t.Errorf("entries %q, skipped %+v", entries, skipped)
	}
	// the matching version is the parent
	entries, _ = pomReading(t, map[string]string{
		"pom.xml": `<project><groupId>g</groupId><artifactId>par</artifactId><version>2.0</version><properties><lv>3.1</lv></properties></project>`,
		"kid/pom.xml": `<project><parent><groupId>g</groupId><artifactId>par</artifactId><version>2.0</version></parent><artifactId>kid</artifactId>
			<dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>${lv}</version></dependency></dependencies></project>`,
	}, "kid/pom.xml")
	if !slices.Equal(entries, []string{"pkg:maven/org.apache.commons/commons-lang3@3.1"}) {
		t.Errorf("%q", entries)
	}
}

// TestPOMActiveByDefaultProfile reads an activeByDefault profile's properties, dependencies and dependency
// management; another profile's are not read.
func TestPOMActiveByDefaultProfile(t *testing.T) {
	entries, skipped := pomReading(t, map[string]string{"pom.xml": `<project><groupId>g</groupId><artifactId>prof</artifactId><version>1</version>
<profiles><profile><id>p</id><activation><activeByDefault>true</activeByDefault></activation>
<properties><pv>8.8</pv></properties>
<dependencyManagement><dependencies><dependency><groupId>m</groupId><artifactId>managed</artifactId><version>4.4</version></dependency></dependencies></dependencyManagement>
<dependencies><dependency><groupId>a</groupId><artifactId>profdep</artifactId><version>1.0</version></dependency></dependencies></profile>
<profile><id>off</id><dependencies><dependency><groupId>a</groupId><artifactId>offdep</artifactId><version>1.0</version></dependency></dependencies></profile></profiles>
<dependencies><dependency><groupId>a</groupId><artifactId>usespv</artifactId><version>${pv}</version></dependency>
<dependency><groupId>m</groupId><artifactId>managed</artifactId></dependency></dependencies></project>`}, "pom.xml")
	if want := []string{"pkg:maven/a/profdep@1.0", "pkg:maven/a/usespv@8.8", "pkg:maven/m/managed@4.4"}; !slices.Equal(entries, want) || len(skipped) != 0 {
		t.Errorf("entries %q, want %q; skipped %+v", entries, want, skipped)
	}
}

// TestPOMUnexpandedText: a nested ${${k}} reference is named whole, and a DTD entity's text is never a version.
func TestPOMUnexpandedText(t *testing.T) {
	entries, skipped := pomReading(t, map[string]string{"pom.xml": `<?xml version="1.0"?>
<!DOCTYPE project [ <!ENTITY ver "5.5"> ]>
<project><groupId>g</groupId><artifactId>ent</artifactId><version>1</version><properties><k>x</k><x>1</x></properties><dependencies>
<dependency><groupId>a</groupId><artifactId>e</artifactId><version>&ver;</version></dependency>
<dependency><groupId>a</groupId><artifactId>e2</artifactId><version>&#x31;.&#50;</version></dependency>
<dependency><groupId>a</groupId><artifactId>n</artifactId><version>${${k}}</version></dependency>
</dependencies></project>`}, "pom.xml")
	if !slices.Equal(entries, []string{"pkg:maven/a/e2@1.2"}) {
		t.Errorf("entries %q", entries)
	}
	if got := skipped["a:n"].Reason; got != "version from ${${k}}, a nested property reference Maven does not expand" {
		t.Errorf("nested: %q", got)
	}
	if got := skipped["a:e"]; got.Version != "&ver;" || !strings.Contains(got.Reason, "entity") {
		t.Errorf("entity: %+v", got)
	}
}

// TestPOMClassifierType gives a dependency's classifier and a type other than jar as purl qualifiers, and keeps
// two classifiers of one artifact apart.
func TestPOMClassifierType(t *testing.T) {
	entries, _ := pomReading(t, map[string]string{"pom.xml": `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><dependencies>
<dependency><groupId>io.netty</groupId><artifactId>netty-tcnative</artifactId><version>2.0.0</version><classifier>linux-x86_64</classifier></dependency>
<dependency><groupId>io.netty</groupId><artifactId>netty-tcnative</artifactId><version>2.0.0</version><classifier>osx-x86_64</classifier></dependency>
<dependency><groupId>io.netty</groupId><artifactId>netty-tcnative</artifactId><version>2.0.0</version></dependency>
<dependency><groupId>x</groupId><artifactId>t</artifactId><version>1</version><type>test-jar</type><scope>test</scope></dependency>
<dependency><groupId>x</groupId><artifactId>j</artifactId><version>1</version><type>jar</type></dependency>
</dependencies></project>`}, "pom.xml")
	want := []string{"pkg:maven/io.netty/netty-tcnative@2.0.0", "pkg:maven/io.netty/netty-tcnative@2.0.0?classifier=linux-x86_64",
		"pkg:maven/io.netty/netty-tcnative@2.0.0?classifier=osx-x86_64", "pkg:maven/x/j@1", "pkg:maven/x/t@1?type=test-jar"}
	if !slices.Equal(entries, want) {
		t.Errorf("\n got %q\nwant %q", entries, want)
	}
	r, err := mavenTree([]byte(`{"groupId":"g","artifactId":"a","version":"1","children":[
		{"groupId":"io.netty","artifactId":"netty-tcnative","version":"2.0.0","classifier":"linux-x86_64","type":"jar"},
		{"groupId":"io.netty","artifactId":"netty-tcnative","version":"2.0.0","classifier":"","type":"jar"},
		{"groupId":"x","artifactId":"t","version":"1","type":"test-jar"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := slices.Sorted(slices.Values(r.entries)), []string{"pkg:maven/io.netty/netty-tcnative@2.0.0",
		"pkg:maven/io.netty/netty-tcnative@2.0.0?classifier=linux-x86_64", "pkg:maven/x/t@1?type=test-jar"}; !slices.Equal(got, want) {
		t.Errorf("tree\n got %q\nwant %q", got, want)
	}
}

// TestPOMSameNameNotModule: a pom.xml in the folder with a dependency's group and artifact at another version (a
// vendored fork, a test fixture) does not make the dependency a module of the project; the same version does.
func TestPOMSameNameNotModule(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"pom.xml": `<project><groupId>com.ex</groupId><artifactId>root</artifactId><version>1</version><dependencies>
			<dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
			<dependency><groupId>com.ex</groupId><artifactId>core</artifactId><version>${project.version}</version></dependency>
			</dependencies></project>`,
		"third_party/commons-text/pom.xml": `<project><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0-fork</version></project>`,
		"core/pom.xml":                     `<project><parent><groupId>com.ex</groupId><artifactId>root</artifactId><version>1</version></parent><artifactId>core</artifactId></project>`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(inv.Entries, "pkg:maven/org.apache.commons/commons-text@1.9") {
		t.Errorf("commons-text 1.9 not checked: %q, kept %+v", inv.Entries, inv.Kept)
	}
	var kept []string
	for _, k := range inv.Kept {
		kept = append(kept, k.Name+"@"+k.Version)
	}
	sort.Strings(kept)
	if kept = slices.Compact(kept); !slices.Equal(kept, []string{"com.ex:core@1"}) {
		t.Errorf("kept %q", kept)
	}
	// a resolved tree: a module at its version is the project's own, a release of the same name is not, and a
	// module of the reactor resolved is whatever version it was given
	r, err := mavenTree([]byte(`{"groupId":"com.ex","artifactId":"root","version":"1","children":[
		{"groupId":"org.apache.commons","artifactId":"commons-text","version":"1.9"},
		{"groupId":"com.ex","artifactId":"core","version":"1"},
		{"groupId":"com.ex","artifactId":"api","version":"2-SNAPSHOT"}]}`),
		map[string]bool{"org.apache.commons:commons-text:1.10.0-fork": true, "com.ex:core:1": true, "com.ex:api:2-SNAPSHOT": true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.entries, []string{"pkg:maven/org.apache.commons/commons-text@1.9"}) || len(r.kept) != 2 {
		t.Errorf("entries %q kept %+v", r.entries, r.kept)
	}
}

// TestPOMPropertyExpansion: a chain resolved by the tenth and last round is a version; one that expands to nothing
// is not; properties that grow a value exponentially stop at maxPOMValue, unresolved; a type and a classifier from
// properties match the dependency management and name the purl.
func TestPOMPropertyExpansion(t *testing.T) {
	var props strings.Builder
	for i := range 9 {
		fmt.Fprintf(&props, "<p%d>${p%d}</p%d>", i, i+1, i)
	}
	props.WriteString("<p9>1.2</p9><empty></empty>")
	for i := range 5 { // b0 = 1.0, each next b holding the previous one 16 times
		fmt.Fprintf(&props, "<b%d>%s</b%d>", i+1, strings.Repeat(fmt.Sprintf("${b%d}", i), 16), i+1)
	}
	props.WriteString("<b0>1.0</b0><cls>linux</cls><typ>test-jar</typ>")
	entries, skipped := pomReading(t, map[string]string{"pom.xml": `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>
<properties>` + props.String() + `</properties>
<dependencyManagement><dependencies>
<dependency><groupId>m</groupId><artifactId>c</artifactId><version>3.0</version><classifier>${cls}</classifier><type>${typ}</type></dependency>
</dependencies></dependencyManagement><dependencies>
<dependency><groupId>x</groupId><artifactId>chain</artifactId><version>${p0}</version></dependency>
<dependency><groupId>x</groupId><artifactId>empty</artifactId><version>${empty}</version></dependency>
<dependency><groupId>x</groupId><artifactId>bomb</artifactId><version>${b5}</version></dependency>
<dependency><groupId>m</groupId><artifactId>c</artifactId><classifier>linux</classifier><type>${typ}</type></dependency>
</dependencies></project>`}, "pom.xml")
	if want := []string{"pkg:maven/m/c@3.0?classifier=linux&type=test-jar", "pkg:maven/x/chain@1.2"}; !slices.Equal(entries, want) {
		t.Errorf("entries %q, want %q", entries, want)
	}
	if got := skipped["x:empty"]; got.Reason != "no version: ${empty} expands to nothing" {
		t.Errorf("empty: %+v", got)
	}
	if got := skipped["x:bomb"]; got.Version != "${b5}" || len(got.Reason) > 200 {
		t.Errorf("bomb: %+v", got)
	}
}

// TestPOMParentLinkOut: a parent pom.xml reached through a link out of the folder is not read: the parent is
// remote.
func TestPOMParentLinkOut(t *testing.T) {
	skipOnWindows(t)
	outside := writeTree(t, map[string]string{"pom.xml": `<project><groupId>g</groupId><artifactId>par</artifactId><version>1</version>
		<properties><lv>3.1</lv></properties></project>`})
	root := writeTree(t, map[string]string{"kid/pom.xml": `<project><parent><groupId>g</groupId><artifactId>par</artifactId><version>1</version></parent>
		<artifactId>kid</artifactId><dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId><version>${lv}</version></dependency></dependencies></project>`})
	if err := os.Symlink(filepath.Join(outside, "pom.xml"), filepath.Join(root, "pom.xml")); err != nil {
		t.Fatal(err)
	}
	r, err := parsePOM(filepath.Join(root, "kid", "pom.xml"), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.entries) != 0 || len(r.skipped) != 1 || !strings.Contains(r.skipped[0].Reason, "not defined in the folder") {
		t.Errorf("entries %q, skipped %+v", r.entries, r.skipped)
	}
}
