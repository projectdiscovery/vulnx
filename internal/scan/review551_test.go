package scan

import "testing"

func TestTomlMultilineEscapedDelimiter(t *testing.T) {
	text := "notes = \"\"\"\n\\\"\"\"\n[mcp_servers.fake]\ncommand = 'npx'\n\"\"\"\n[mcp_servers.real]\ncommand = 'npx'\n"
	got := tomlMCPServers(text)
	if len(got) != 1 || got[0].name != "real" {
		t.Fatalf("got %+v, want only real", got)
	}
}

func TestDockerfileHeredocsLiteralText(t *testing.T) {
	for _, in := range []string{`RUN ["echo", "<<EOF"]`, `RUN echo "<<EOF"`, `RUN echo '<<EOF'`, `RUN cat <<<EOF`} {
		if got := dockerfileHeredocs(in); len(got) != 0 {
			t.Errorf("%s: got %v", in, got)
		}
	}
	if got := dockerfileHeredocs("RUN cat <<-EOF > f"); len(got) != 1 || got[0] != "EOF" {
		t.Errorf("real heredoc: got %v", got)
	}
	refs, _ := dockerfileImages([]byte("FROM alpine:3.20\nRUN [\"echo\", \"<<EOF\"]\nFROM busybox:1\n"), nil)
	if len(refs) != 2 {
		t.Errorf("refs %v", refs)
	}
}

func TestProjectFileGroupCondition(t *testing.T) {
	raw := []byte(`<Project><ItemGroup><PackageReference Include="X" Version="1.0.0"/></ItemGroup>` +
		`<ItemGroup Condition="'1' == '0'"><PackageReference Remove="X"/></ItemGroup></Project>`)
	r, err := parseProjectFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.entries) != 1 {
		t.Fatalf("entries %v: X dropped by a conditional group's Remove", r.entries)
	}
}
