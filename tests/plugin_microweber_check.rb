# Behavioral check for the Microweber plugin's landing markers.
#
# Usage: ruby plugin_microweber_check.rb <plugins directory>
# Exits 1 if a genuine Microweber landing does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_2019 = <<~HTML
  <!DOCTYPE HTML><html><head>
  <meta name="generator" content="Microweber" />
  <script src="http://example.test/apijs_combined?mwv=2.0.19" id="mw-js-core-scripts"></script>
  <script src="http://example.test/userfiles/cache/livewire/2.0.19/livewire/livewire.js"></script>
  </head><body><p>Welcome</p></body></html>
HTML

REAL_2021 = <<~HTML
  <!DOCTYPE HTML><html><head>
  <meta name="generator" content="Microweber" />
  <script src="/apijs_combined?mwv=2.0.21" id="mw-js-core-scripts"></script>
  </head><body><p>Welcome</p></body></html>
HTML

WHITE_LABEL_ASSETS = <<~HTML
  <!doctype html><html><head><title>Acme Shop</title>
  <link rel="stylesheet" href="/userfiles/modules/microweber/default.css">
  <script src="/apijs_combined?mwv=2.0.20"></script>
  </head><body>Acme</body></html>
HTML

WHITE_LABEL_LIVEWIRE_ASSETS = <<~HTML
  <!doctype html><html><head><title>Acme Shop</title>
  <link rel="stylesheet" href="/userfiles/modules/microweber/default.css">
  <script src="/userfiles/cache/livewire/2.0.20/livewire/livewire.js"></script>
  </head><body>Acme</body></html>
HTML

WHITE_LABEL_LIVEWIRE_SHORT_ASSETS = <<~HTML
  <!doctype html><html><head><title>Acme Shop</title>
  <link rel="stylesheet" href="/userfiles/modules/microweber/default.css">
  <script src="/userfiles/cache/livewire/2.0.20/livewire.js"></script>
  </head><body>Acme</body></html>
HTML

UNVERSIONED_MWV_WITH_LIVEWIRE = <<~HTML
  <!doctype html><html><head><title>Acme Shop</title>
  <link rel="stylesheet" href="/userfiles/modules/microweber/default.css">
  <script>var mwvUrl = '/apijs_combined?mwv=' + version;</script>
  <script src="/userfiles/cache/livewire/2.0.20/livewire.js"></script>
  </head><body>Acme</body></html>
HTML

GENERATOR_WITH_VERSION = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta name="generator" content="Microweber 2.0.21"></head><body>Acme</body></html>
HTML

FOOTER_LINK_ONLY_WITH_MWV = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <script src="/apijs_combined?mwv=2.0.21"></script></head>
  <body><span>Powered by <a href="https://microweber.com">Microweber</a></span></body></html>
HTML

FOOTER_LOOKALIKE_HOST = <<~HTML
  <!doctype html><html><head><title>Acme</title></head><body>
  <span>Powered by <a href="https://microweber.com.example.net">Microweber</a>
  <a href="https://microweber.com.example.net">Make Web</a></span></body></html>
HTML

FOOTER_LINK_WITH_UNRELATED_MAKE_WEB = <<~HTML
  <!doctype html><html><head><title>Article</title></head><body>
  <p>We make web apps for teams.</p>
  <p>#{"x" * 250}</p>
  <span>Powered by <a href="https://microweber.com">Microweber</a></span>
  </body></html>
HTML

FOOTER_LINK_WITH_PROSE_AFTER = <<~HTML
  <!doctype html><html><head><title>Article</title></head><body>
  <p>Powered by <a href="https://microweber.com">Microweber</a> — we make web apps for teams.</p>
  </body></html>
HTML

MIXED_RELEASE_MARKERS = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Microweber" />
  <script src="/apijs_combined?mwv=2.0.21"></script>
  <script src="/userfiles/cache/livewire/2.0.19/livewire/livewire.js"></script>
  </head><body><p>Welcome</p></body></html>
HTML

FOOTER_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme</title></head><body>
  <span>Powered by <a href="https://microweber.com">Microweber</a>
  (<a class="MW" href="https://microweber.com">MW</a>)
  <a href="https://microweber.com">Make Web</a></span>
  </body></html>
HTML

GENERATOR_REVERSED = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta content="Microweber" name="generator"></head><body>Acme</body></html>
HTML

GENERIC_ARTICLE = <<~HTML
  <!doctype html><html><head><title>CMS comparison</title></head><body>
  <p>Microweber is an open-source CMS. See https://microweber.com for details.</p>
  </body></html>
HTML

ESCAPED_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Microweber documentation</title></head>
  <body><pre>&lt;meta name="generator" content="Microweber"/&gt;</pre></body></html>
HTML

OTHER_GENERATOR = <<~HTML
  <!doctype html><html><head><title>Blog</title>
  <meta name="generator" content="WordPress 6.8"></head>
  <body><p>A comment mentions Microweber and https://microweber.com.</p></body></html>
HTML

RELEASE_MARKER_ONLY_MWV = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <script src="/apijs_combined?mwv=2.0.21"></script></head>
  <body>Nothing here.</body></html>
HTML

RELEASE_MARKER_ONLY_LIVEWIRE = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <script src="/userfiles/cache/livewire/2.0.21/livewire/livewire.js"></script>
  </head><body>Nothing here.</body></html>
HTML

FOOTER_PROSE = <<~HTML
  <!doctype html><html><head><title>Article</title></head><body>
  <p>The Microweber footer reads "Powered by Microweber", links to
  https://microweber.com and ends with "Make Web".</p></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Microweber</title></head>
  <body><h1>Microweber reviews</h1><p>An article about Microweber.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_microweber_check.rb <plugins directory>"
load File.join(plugins_directory, "microweber.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Microweber" unless plugin.name == "Microweber"
abort "expected website https://microweber.com" unless plugin.website == "https://microweber.com"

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
  "real 2.0.19 landing" => [REAL_2019, true, "2.0.19"],
  "real 2.0.21 landing" => [REAL_2021, true, "2.0.21"],
  "white-label landing with core assets" => [WHITE_LABEL_ASSETS, true, "2.0.20"],
  "white-label landing with only the livewire cache bundle" => [WHITE_LABEL_LIVEWIRE_ASSETS, true, "2.0.20"],
  "white-label landing with the short livewire cache bundle" => [WHITE_LABEL_LIVEWIRE_SHORT_ASSETS, true, "2.0.20"],
  "unversioned mwv literal with a versioned livewire cache bundle" => [UNVERSIONED_MWV_WITH_LIVEWIRE, true, "2.0.20"],
  "generator meta carrying a version" => [GENERATOR_WITH_VERSION, true, nil],
  "mwv release takes precedence over a stale livewire release" => [MIXED_RELEASE_MARKERS, true, "2.0.21"],
  "shipped powered-by footer" => [FOOTER_ONLY, true, nil],
  "reversed generator meta" => [GENERATOR_REVERSED, true, nil],
  "generic Microweber article" => [GENERIC_ARTICLE, false, nil],
  "escaped code sample" => [ESCAPED_CODE_SAMPLE, false, nil],
  "other product generator" => [OTHER_GENERATOR, false, nil],
  "title-only article" => [TITLE_ONLY, false, nil],
  "release marker without a product marker (mwv)" => [RELEASE_MARKER_ONLY_MWV, false, nil],
  "release marker without a product marker (livewire)" => [RELEASE_MARKER_ONLY_LIVEWIRE, false, nil],
  "prose describing the shipped footer" => [FOOTER_PROSE, false, nil],
  "footer link without Make Web plus a release marker" => [FOOTER_LINK_ONLY_WITH_MWV, false, nil],
  "footer link on a lookalike host" => [FOOTER_LOOKALIKE_HOST, false, nil],
  "footer link plus unrelated prose using make web" => [FOOTER_LINK_WITH_UNRELATED_MAKE_WEB, false, nil],
  "footer link plus make web prose within 200 characters after the link" => [FOOTER_LINK_WITH_PROSE_AFTER, false, nil],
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
  puts "plugin_microweber_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Microweber", "microweber.rb", cases, plugins_directory)
end
