# Behavioral check for the GPAC plugin's Server-header release match.
#
# Usage: ruby plugin_gpac_check.rb <plugins directory>
# Exits 1 if a genuine GPAC Server header does not match and extract the
# release, or a lookalike header does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

plugins_directory = ARGV[0]
load File.join(plugins_directory, "gpac.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "headers[server]" }

failures = []
failures << "no headers[server] match" if match.nil?

if match
  regexp = match[:version]
  failures << "no version regexp" if regexp.nil?

  if regexp
    header = regexp.match("GPAC 26.02")
    failures << "GPAC 26.02 did not match" if header.nil?
    failures << "GPAC 26.02 release was #{header[1].inspect}" if header && header[1] != "26.02"

    dotted = regexp.match("GPAC/26.07.0")
    failures << "GPAC/26.07.0 did not match" if dotted.nil?
    failures << "GPAC/26.07.0 release was #{dotted[1].inspect}" if dotted && dotted[1] != "26.07.0"

    failures << "nginx Server header matched" if regexp.match?("nginx/1.27.0")
    failures << "custom user agent matched" if regexp.match?("MyCustomServer")
    failures << "GPAC string without a release matched" if regexp.match?("GPAC server")
  end
end

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
