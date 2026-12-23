# Behavioral check for the OpenDeepWiki plugin's product-specific markers.
#
# Usage: ruby plugin_opendeepwiki_check.rb <plugins directory>
# Exits 1 if a genuine OpenDeepWiki landing does not match or a lookalike does.

require_relative "whatweb_plugin_stub"

TITLE = '<title>OpenDeepWiki</title>'
APPLICATION = '<meta name="application-name" content="OpenDeepWiki"/>'
DESCRIPTION = '<meta name="description" content="AI-powered code knowledge base for repository analysis and documentation generation"/>'

# The landing metadata emitted by web/app/layout.tsx and web/lib/repo-seo.ts.
REAL_LANDING = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  #{APPLICATION}
  #{TITLE}
  #{DESCRIPTION}
  <meta property="og:title" content="OpenDeepWiki"/>
  <meta property="og:description" content="AI-powered code knowledge base for repository analysis and documentation generation"/>
  <meta property="og:site_name" content="OpenDeepWiki"/>
  <link rel="icon" href="/favicon.png"/>
  </head><body><div id="__next"></div></body></html>
HTML

# Metadata may be emitted before the title by a different renderer.
METADATA_FIRST = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  #{APPLICATION}
  #{DESCRIPTION}
  #{TITLE}
  </head><body><div id="__next"></div></body></html>
HTML

# The description alternative alone (no application-name meta) must match.
DESCRIPTION_ONLY = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  #{TITLE}
  #{DESCRIPTION}
  </head><body></body></html>
HTML

# Attribute order inside the meta tag is not significant.
REVERSED_ATTRIBUTES = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  <meta content="OpenDeepWiki" name="application-name"/>
  #{TITLE}
  </head><body></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html lang="en"><head>#{TITLE}</head><body></body></html>
HTML

TITLE_WITH_WRONG_DESCRIPTION = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  #{TITLE}
  <meta name="description" content="A different code search product"/>
  </head><body></body></html>
HTML

# An unclosed or extended closing tag must not satisfy the exact title marker.
BROKEN_TITLE_TAG = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  <title>OpenDeepWiki</titlex>
  #{APPLICATION}
  </head><body></body></html>
HTML

# Documentation that quotes the landing markup in a pre block must not match.
ESCAPED_METADATA = <<~HTML
  <!DOCTYPE html><html lang="en"><head><title>Engineering notes</title></head>
  <body><pre>&lt;title&gt;OpenDeepWiki&lt;/title&gt;
  &lt;meta name="application-name" content="OpenDeepWiki"/&gt;</pre></body></html>
HTML

MENTION_ONLY = <<~HTML
  <!DOCTYPE html><html lang="en"><head><title>Engineering blog</title></head>
  <body><h1>We evaluated OpenDeepWiki for our repository docs</h1></body></html>
HTML

UNRELATED = <<~HTML
  <!DOCTYPE html><html lang="en"><head><title>AcmeWiki</title>
  <meta name="application-name" content="AcmeWiki"/>
  <meta name="description" content="Acme internal documentation"/></head><body></body></html>
HTML

FAR_MARKER = <<~HTML
  <!DOCTYPE html><html lang="en"><head>#{TITLE}</head><body>
  <p>#{'filler ' * 400}</p>
  <span>#{APPLICATION}</span></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "opendeepwiki.rb")
plugin = Plugin.plugins.last
abort "unexpected plugin name: #{plugin.name.inspect}" unless plugin.name == "OpenDeepWiki"
abort "unexpected plugin website: #{plugin.website.inspect}" unless plugin.website == "https://github.com/AIDotNet/OpenDeepWiki"
patterns = plugin.matches
                 .select { |match| (match[:search].nil? || match[:search] == "body") && match[:regexp] }
                 .map { |match| match[:regexp] }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

FIXTURES = {
  "real landing metadata" => [REAL_LANDING, true],
  "metadata first" => [METADATA_FIRST, true],
  "description only" => [DESCRIPTION_ONLY, true],
  "reversed attributes" => [REVERSED_ATTRIBUTES, true],
  "title only" => [TITLE_ONLY, false],
  "wrong description" => [TITLE_WITH_WRONG_DESCRIPTION, false],
  "broken title closing tag" => [BROKEN_TITLE_TAG, false],
  "mention only" => [MENTION_ONLY, false],
  "escaped metadata quote" => [ESCAPED_METADATA, false],
  "unrelated product" => [UNRELATED, false],
  "marker outside the window" => [FAR_MARKER, false],
}.freeze

failures = FIXTURES.filter_map do |name, (page, expected)|
  actual = matched?(patterns, page)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "OpenDeepWiki plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = FIXTURES.transform_values { |page, expected| [page, expected, nil, 200] }
  check_whatweb_runtime("OpenDeepWiki", "opendeepwiki.rb", cases, plugins_directory)
end
