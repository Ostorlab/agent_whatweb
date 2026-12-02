# Behavioral check for the WP Rocket plugin's generator-meta markers.
#
# Usage: ruby plugin_wp_rocket_check.rb <plugins directory>
# Exits 1 if a genuine WP Rocket landing does not match, the release is not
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
  <meta name="generator" content="WP Rocket 3.24.1" data-wpr-features="wpr_preload_links wpr_desktop" />
  </head><body>Example</body></html>
HTML

FIXED = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="WP Rocket 3.24.2" data-wpr-features="wpr_mobile" />
  </head><body>Example</body></html>
HTML

NO_RELEASE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="WP Rocket" data-wpr-features="wpr_mobile" />
  </head><body>Example</body></html>
HTML

WORDPRESS_LOOKALIKE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="WordPress 6.5" />
  </head><body>Example</body></html>
HTML

PROSE_LOOKALIKE = <<~HTML
  <!doctype html><html><head><title>Speed</title></head>
  <body>WP Rocket 3.24.1 is a caching plugin.</body></html>
HTML

DECOY_FIRST_RELEASE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="WP Rocket 9.9.9" />
  <meta name="generator" content="WP Rocket 3.24.1" data-wpr-features="wpr_mobile" />
  </head><body>Example</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "wp_rocket.rb")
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
failures << "vulnerable release not extracted" unless extracted_version(version_patterns, VULNERABLE) == "3.24.1"
failures << "fixed release not extracted" unless extracted_version(version_patterns, FIXED) == "3.24.2"
if extracted_version(version_patterns, NO_RELEASE) != nil
  failures << "version extracted from a version-less tag"
end
if extracted_version(version_patterns, DECOY_FIRST_RELEASE) != "3.24.1"
  failures << "release extracted from a generator tag without the feature marker"
end
if matched?(body_patterns, WORDPRESS_LOOKALIKE)
  failures << "WordPress generator lookalike matched"
end
if matched?(body_patterns, PROSE_LOOKALIKE)
  failures << "prose lookalike matched"
end

if failures.empty?
  puts "WP Rocket plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
