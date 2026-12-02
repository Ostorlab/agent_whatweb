# Behavioral check for the Rejetto HTTP File Server plugin's Server header.
#
# Usage: ruby plugin_rejetto_hfs_check.rb <plugins directory>
# Exits 1 if a genuine HFS response does not match, a version is not extracted,
# or a lookalike matches.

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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "rejetto_hfs.rb")
plugin = Plugin.plugins.last

product_patterns = plugin.matches
                         .select { |match| match[:search] == "headers[server]" && match[:regexp].is_a?(Regexp) }
                         .map { |match| match[:regexp] }
version_patterns = plugin.matches
                         .select { |match| match[:search] == "headers[server]" && match[:version].is_a?(Regexp) }
                         .map { |match| match[:version] }

def product_matched?(patterns, header)
  patterns.any? { |pattern| header.match?(pattern) }
end

def version_of(patterns, header)
  patterns.each do |pattern|
    match = header.match(pattern)
    return match[1] unless match.nil?
  end
  nil
end

VULNERABLE_HEADER = "HFS 3.2.0 2026-07-05T10:05:41.000Z"
FIXED_HEADER = "HFS 3.2.1 2026-07-13T15:07:16.000Z"
LOOKALIKE_HEADER = "nginx/1.25.3"
SIMILAR_NAME_HEADER = "HFSomething 1.0"

failures = []
failures << "vulnerable header did not match" unless product_matched?(product_patterns, VULNERABLE_HEADER)
failures << "fixed header did not match" unless product_matched?(product_patterns, FIXED_HEADER)
failures << "vulnerable version not extracted" unless version_of(version_patterns, VULNERABLE_HEADER) == "3.2.0"
failures << "fixed version not extracted" unless version_of(version_patterns, FIXED_HEADER) == "3.2.1"
if product_matched?(product_patterns, LOOKALIKE_HEADER)
  failures << "generic nginx header matched"
end
if product_matched?(product_patterns, SIMILAR_NAME_HEADER)
  failures << "similar-name header matched"
end

if failures.empty?
  puts "Rejetto HTTP File Server plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
