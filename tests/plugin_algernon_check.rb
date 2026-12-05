# Behavioral check for the Algernon plugin's Server header.
#
# Usage: ruby plugin_algernon_check.rb <plugins directory>
# Exits 1 if a genuine Algernon header does not match, a version is not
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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "algernon.rb")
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

failures = []
failures << "vulnerable header did not match" unless product_matched?(product_patterns, "Algernon 1.17.9")
failures << "fixed header did not match" unless product_matched?(product_patterns, "Algernon 1.17.10")
failures << "slash header did not match" unless product_matched?(product_patterns, "Algernon/1.18.0")
failures << "vulnerable version not extracted" unless version_of(version_patterns, "Algernon 1.17.9") == "1.17.9"
failures << "fixed version not extracted" unless version_of(version_patterns, "Algernon 1.17.10") == "1.17.10"
failures << "slash version not extracted" unless version_of(version_patterns, "Algernon/1.18.0") == "1.18.0"
failures << "two-part version not extracted" unless version_of(version_patterns, "Algernon 1.17") == "1.17"
if product_matched?(product_patterns, "nginx/1.25.3")
  failures << "generic nginx header matched"
end
if product_matched?(product_patterns, "Algernoncms 1.0")
  failures << "similar-name header matched"
end

if failures.empty?
  puts "Algernon plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
