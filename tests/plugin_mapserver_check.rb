# Behavioral checks for current and legacy MapServer CGI fingerprints.
# Usage: ruby plugin_mapserver_check.rb <plugins directory>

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
  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end
  def passive(&block)
    @passive = block if block
    @passive
  end
  def method_missing(*_args); end
end
plugins_directory = ARGV.fetch(0)
load File.join(plugins_directory, 'mapserver.rb')
plugin = Plugin.plugins.fetch(0)
def observations(plugin, body)
  matches = plugin.matches.filter_map do |match|
    if match[:text] && body.include?(match[:text])
      match
    elsif match[:regexp] && match[:regexp].match?(body)
      match
    elsif match[:version] && (version = body.match(match[:version]))
      match.merge(version: version.captures)
    end
  end
  if plugin.passive
    plugin.instance_variable_set(:@body, body)
    matches.concat(plugin.instance_eval(&plugin.passive))
  end
  matches
end
cases = {
  'modern error title' => ['<TITLE>MapServer Message</TITLE>', true],
  'mixed-case spaced title' => ["<title>\n MapServer Message \n</title>", true],
  'msCGILoadMap error' => ['msCGILoadMap(): Web application error. CGI variable "map" is not set.', true],
  'loadParams error' => ['loadParams(): Web application error. QUERY_STRING is set, but empty.', true],
  'legacy regular expression error' => ["<BODY BGCOLOR=\"#FFFFFF\">\nmsLoadMap(): Regular expression error", true],
  'legacy empty query' => ["No query information to decode. QUERY_STRING is set, but empty.\n", true],
  'other CGI error' => ['<title>Application error</title><p>CGI variable map is not set.</p>', false],
  'prose mention' => ['<title>GIS docs</title><p>MapServer open-source engine</p>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !observations(plugin, body).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
version_body = '<HEAD><TITLE>MapServer Message</TITLE></HEAD><!-- MapServer version 8.4.0 OUTPUT=PNG -->'
versions = observations(plugin, version_body).flat_map { |match| Array(match[:version]) }
failures << "legacy release comment: expected 8.4.0, got #{versions.inspect}" unless versions.include?('8.4.0')
abort failures.join("\n") unless failures.empty?
puts "mapserver: #{cases.size + 1} cases passed"

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  # Legacy URL-scoped/version predicates retain their separate DSL checks.
  runtime_cases = cases.reject { |case_name, _| case_name == "legacy regular expression error" }
  check_whatweb_runtime("MapServer", "mapserver.rb", runtime_cases, plugins_directory)
end
