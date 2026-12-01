# Behavioral check for the Ghost plugin's generator-meta markers.
#
# Usage: ruby plugin_ghost_check.rb <plugins directory>
# Exits 1 if a genuine Ghost landing does not match, the release is not
# extracted, or a lookalike matches.

class Plugin
  @plugins = []

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

VULNERABLE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Ghost 6.76">
  <script data-key="0123456789abcdef0123456789abcdef" data-ghost="https://example.com/"></script>
  </head><body>Ghost</body></html>
HTML

FIXED = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Ghost 6.77">
  </head><body>Ghost</body></html>
HTML

NO_RELEASE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Ghost">
  </head><body>Ghost</body></html>
HTML

PRERELEASE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Ghost 5.0.0-beta.1">
  </head><body>Ghost</body></html>
HTML

REVERSED = <<~HTML
  <!doctype html><html><head>
  <meta content="Ghost 6.76" name="generator">
  </head><body>Ghost</body></html>
HTML

PROSE_LOOKALIKE = <<~HTML
  <!doctype html><html><head><title>Publishing</title></head>
  <body>We migrated from Ghost 6.76 last year.</body></html>
HTML

OTHER_GENERATOR = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="WordPress 6.5">
  </head><body>Example</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "ghost.rb")
plugin = Plugin.plugins.last
body_matches = plugin.matches.select { |match| match[:search] == "body" }
body_patterns = body_matches.map { |match| match[:regexp] }.compact
version_patterns = body_matches.map { |match| match[:version] }.compact

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

def extracted_version(patterns, page)
  patterns.each do |pattern|
    match = page.match(pattern)
    return match[1] if match
  end
  nil
end

failures = []
failures << "vulnerable landing did not match" unless matched?(body_patterns, VULNERABLE)
failures << "fixed landing did not match" unless matched?(body_patterns, FIXED)
failures << "version-less landing did not match" unless matched?(body_patterns, NO_RELEASE)
failures << "pre-release landing did not match" unless matched?(body_patterns, PRERELEASE)
failures << "reversed-attribute landing did not match" unless matched?(body_patterns, REVERSED)
failures << "vulnerable release not extracted" unless extracted_version(version_patterns, VULNERABLE) == "6.76"
failures << "fixed release not extracted" unless extracted_version(version_patterns, FIXED) == "6.77"
if extracted_version(version_patterns, PRERELEASE) != "5.0.0-beta.1"
  failures << "pre-release version not extracted"
end
if extracted_version(version_patterns, REVERSED) != "6.76"
  failures << "reversed-attribute version not extracted"
end
if matched?(body_patterns, PROSE_LOOKALIKE)
  failures << "prose lookalike matched"
end
if matched?(body_patterns, OTHER_GENERATOR)
  failures << "other generator matched"
end

if failures.empty?
  puts "Ghost plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
