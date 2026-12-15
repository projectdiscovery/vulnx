package scan

import (
	"slices"
	"sort"
	"testing"
)

// TestMavenProject reads a multi-module Maven project: versions from properties and dependencyManagement in a
// parent POM in the folder, a dependency on another module kept as the project's own, and what only a Maven
// resolution would give (a remote parent's or a BOM's managed version, a range, an undefined property) listed as
// not checked with why. Every dependency a pom.xml names is direct; the transitive ones are not known.
func TestMavenProject(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"pom.xml": `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <properties>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>${jackson.version}</version>
      </dependency>
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-dependencies</artifactId>
        <version>3.2.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId>
    <version>3.11.0</version><dependencies><dependency><groupId>x</groupId><artifactId>plugin-only</artifactId><version>1</version></dependency></dependencies>
  </plugin></plugins></build>
</project>`,
		"app/pom.xml": `<project>
  <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent>
  <artifactId>app</artifactId>
  <dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
    <dependency><groupId>${project.groupId}</groupId><artifactId>core</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>[30.0,)</version></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${undefined.version}</version></dependency>
    <dependency><groupId>com.oracle</groupId><artifactId>ojdbc</artifactId><version>8</version><scope>system</scope>
      <systemPath>${basedir}/lib/ojdbc8.jar</systemPath></dependency>
  </dependencies>
</project>`,
		"core/pom.xml": `<project>
  <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version><relativePath>../pom.xml</relativePath></parent>
  <artifactId>core</artifactId>
  <dependencies>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.12.0</version></dependency>
  </dependencies>
</project>`,
		"standalone/pom.xml": `<project>
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.2.0</version><relativePath/></parent>
  <groupId>org.demo</groupId><artifactId>standalone</artifactId><version>0.0.1</version>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId></dependency>
  </dependencies>
</project>`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2", "pkg:maven/junit/junit@4.13.2",
		"pkg:maven/org.apache.commons/commons-lang3@3.12.0"}
	got := slices.Clone(inv.Entries)
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("entries\n got %q\nwant %q", got, want)
	}
	if src := inv.EntrySource["pkg:maven/junit/junit@4.13.2"]; src != "pom.xml" {
		t.Errorf("junit counted under %q, want the parent pom.xml", src)
	}
	if found := inv.FoundIn["pkg:maven/junit/junit@4.13.2"]; len(found) != 3 {
		t.Errorf("junit is inherited by both modules: found in %q", found)
	}
	reasons := map[string]string{}
	for _, c := range inv.NotAssessed {
		reasons[c.Name] = c.Source + ": " + c.Reason
	}
	for name, why := range map[string]string{
		"com.google.guava:guava":                           "app/pom.xml: a version range",
		"org.springframework.boot:spring-boot-starter-web": "app/pom.xml: version managed by an imported BOM, which needs a Maven resolution",
		"org.example:lib":                                  "app/pom.xml: version from ${undefined.version}, a property not defined in the folder",
		"com.oracle:ojdbc":                                 "app/pom.xml: a system-scope jar on a local path",
		"org.springframework.boot:spring-boot-starter":     "standalone/pom.xml: version managed by the parent POM org.springframework.boot:spring-boot-starter-parent:3.2.0, not in the folder",
	} {
		if reasons[name] != why {
			t.Errorf("%s: %q, want %q", name, reasons[name], why)
		}
	}
	if len(inv.NotAssessed) != 5 {
		t.Errorf("not checked: %+v", inv.NotAssessed)
	}
	if len(inv.Kept) != 1 || inv.Kept[0].Name != "com.example:core" || inv.Kept[0].Version != "1.0.0" || inv.Kept[0].Reason != "a module of this project" {
		t.Errorf("kept: %+v", inv.Kept)
	}
	for _, ref := range []string{"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2", "vulnx:maven/com.example:core@1.0.0",
		"vulnx:maven/com.google.guava:guava@[30.0,)"} {
		if d := inv.Deps[ref]; d == nil || d.Scope != ScopeDirect || len(d.Notes) == 0 {
			t.Errorf("%s: %+v", ref, d)
		}
	}
}

// TestGradleLock reads a Gradle lockfile, the current one and a configuration's from before Gradle 6.
func TestGradleLock(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"gradle.lockfile": "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build.\n" +
			"com.google.guava:failureaccess:1.0.1=compileClasspath,runtimeClasspath\ncom.google.guava:guava:31.1-jre=compileClasspath\n" +
			"org.junit:junit-bom:5.9.0=testCompileClasspath\nbroken-line\nempty=annotationProcessor\n",
		"sub/buildscript-gradle.lockfile":                       "org.jetbrains.kotlin:kotlin-gradle-plugin:1.9.0=classpath\n",
		"old/gradle/dependency-locks/compileClasspath.lockfile": "org.slf4j:slf4j-api:1.7.36\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Clone(inv.Entries)
	sort.Strings(got)
	want := []string{"pkg:maven/com.google.guava/failureaccess@1.0.1", "pkg:maven/com.google.guava/guava@31.1-jre",
		"pkg:maven/org.jetbrains.kotlin/kotlin-gradle-plugin@1.9.0", "pkg:maven/org.junit/junit-bom@5.9.0", "pkg:maven/org.slf4j/slf4j-api@1.7.36"}
	if !slices.Equal(got, want) {
		t.Errorf("entries\n got %q\nwant %q", got, want)
	}
	if d := inv.Deps["pkg:maven/com.google.guava/guava@31.1-jre"]; d == nil || d.Scope != ScopeUnknown || len(d.Notes) != 1 {
		t.Errorf("guava: %+v", d)
	}
}
