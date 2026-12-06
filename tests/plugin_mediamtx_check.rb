# Behavioral check for the MediaMTX plugin's exact Server-header match.
#
# Usage: ruby plugin_mediamtx_check.rb <plugins directory>
# Exits 1 if a genuine MediaMTX Server header does not match, or a lookalike
# header does.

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
load File.join(plugins_directory, "mediamtx.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "headers[server]" }

failures = []
failures << "no headers[server] match" if match.nil?

if match
  regexp = match[:regexp]
  failures << "no regexp" if regexp.nil?

  if regexp
    failures << "exact mediamtx did not match" unless regexp.match?("mediamtx")
    failures << "mixed-case MediaMTX did not match" unless regexp.match?("MediaMTX")
    failures << "padded mediamtx did not match" unless regexp.match?(" mediamtx ")

    failures << "nginx matched" if regexp.match?("nginx/1.27.0")
    failures << "mediamtx-clone matched" if regexp.match?("mediamtx-clone")
    failures << "MyMediaMTXServer matched" if regexp.match?("MyMediaMTXServer")
    failures << "mediamtx version matched" if regexp.match?("mediamtx/1.21.3")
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
