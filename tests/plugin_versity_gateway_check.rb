# Behavioral check for the Versity Gateway plugin's Server-header match.
#
# Usage: ruby plugin_versity_gateway_check.rb <plugins directory>
# Exits 1 if a genuine Versity Gateway Server header does not match, or a
# lookalike header does.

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
load File.join(plugins_directory, "versity_gateway.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "headers[server]" }

failures = []
failures << "no headers[server] match" if match.nil?

if match
  regexp = match[:regexp]
  failures << "no regexp" if regexp.nil?

  if regexp
    failures << "exact VERSITYGW did not match" unless regexp.match?("VERSITYGW")
    failures << "mixed-case did not match" unless regexp.match?("VersityGW")
    failures << "padded did not match" unless regexp.match?(" VERSITYGW ")
    failures << "comma-chained did not match" unless regexp.match?("BaseHTTP/0.6 Python/3.14.10, VERSITYGW")
    failures << "versioned chained did not match" unless regexp.match?("nginx/1.27.0, VERSITYGW/1.6.0")

    failures << "nginx matched" if regexp.match?("nginx/1.27.0")
    failures << "MinIO matched" if regexp.match?("MinIO")
    failures << "clone matched" if regexp.match?("VERSITYGW-clone")
    failures << "prefixed matched" if regexp.match?("MyVERSITYGW")
    failures << "suffixed matched" if regexp.match?("VERSITYGWn")
    failures << "empty header matched" if regexp.match?("")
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
