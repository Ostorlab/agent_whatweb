# Behavioral check for the TubeHaus plugin's web-app landing and release.
#
# Usage: ruby plugin_tubehaus_check.rb <plugins directory>
# Exits 1 if a genuine TubeHaus landing does not match, a lookalike matches, or
# the release is not read. When WHATWEB_BINARY is set, the fixtures are also
# run through the real WhatWeb runtime.
#
# The two landing fixtures are the product's real web/index.html from the
# v2.10.0 and v3.1.0 tags with the image build's `__V__` placeholder replaced
# by the release, exactly as .github/workflows/image-web.yml does.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "tubehaus")

REAL_210 = File.read(File.join(FIXTURES, "landing-2.10.0.html"))
REAL_310 = File.read(File.join(FIXTURES, "landing-3.1.0.html"))
DEV_UNVERSIONED = File.read(File.join(FIXTURES, "landing-dev-unversioned.html"))
INVIDIOUS = File.read(File.join(FIXTURES, "lookalike-invidious.html"))
ASSETS_NO_NAME = File.read(File.join(FIXTURES, "lookalike-assets-no-name.html"))
NAME_NO_ASSETS = File.read(File.join(FIXTURES, "lookalike-name-no-assets.html"))

DEV_VERSIONED = <<~HTML
  <!doctype html><html><head><title>튜브하우스</title>
  <link rel="manifest" href="/y/manifest.webmanifest" crossorigin="use-credentials">
  <link rel="stylesheet" href="/y/app.css?v=2.10.0">
  <script>if(document.documentElement.lang!=="ko")document.title="TubeHaus"</script>
  </head><body data-route=""></body></html>
HTML

MANIFEST_AND_PROSE_ONLY = <<~HTML
  <!doctype html><html><head><title>TubeHaus article</title>
  <link rel="manifest" href="/y/manifest.webmanifest">
  </head><body><p>TubeHaus is an open-source YouTube front end.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_tubehaus_check.rb <plugins directory>"
load File.join(plugins_directory, "tubehaus.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name TubeHaus" unless plugin.name == "TubeHaus"
abort "expected website https://github.com/biolend83/tubehaus" unless plugin.website == "https://github.com/biolend83/tubehaus"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]
    next false unless match[:version].nil?

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def page_version(plugin, page)
  plugin.matches.each do |match|
    next unless match[:search] == "body" && match[:version]

    hit = page.match(match[:version])
    return hit[1] if hit
  end
  nil
end

cases = {
  "real 2.10.0 web-app landing" => [REAL_210, true, "2.10.0"],
  "real 3.1.0 web-app landing" => [REAL_310, true, "3.1.0"],
  "dev build with the unreplaced placeholder" => [DEV_UNVERSIONED, true, nil],
  "versioned bundle with the product markers" => [DEV_VERSIONED, true, "2.10.0"],
  "Invidious landing" => [INVIDIOUS, false, nil],
  "shipped assets without the product name" => [ASSETS_NO_NAME, false, nil],
  "product name in an article without the assets" => [NAME_NO_ASSETS, false, nil],
  "manifest and prose without the shipped stylesheet" => [MANIFEST_AND_PROSE_ONLY, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = page_matched?(plugin, body)
  version = page_version(plugin, body)
  problems = []
  problems << "expected product #{expected}, got #{actual}" if actual != expected
  problems << "expected version #{expected_version.inspect}, got #{version.inspect}" if version != expected_version
  "#{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_tubehaus_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("TubeHaus", "tubehaus.rb", cases, plugins_directory)
end
