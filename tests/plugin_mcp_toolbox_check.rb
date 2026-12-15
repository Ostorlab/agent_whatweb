# Behavioral check for the Google MCP Toolbox plugin's landing markers.
#
# Usage: ruby plugin_mcp_toolbox_check.rb <plugins directory>
# Exits 1 if a genuine Toolbox landing does not match or a lookalike matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_mcp_toolbox_check.rb <plugins directory>"
load File.join(plugins_directory, "mcp_toolbox.rb")
plugin = Plugin.plugins.last

texts = plugin.matches.select { |match| match[:text].is_a?(String) }.map { |match| match[:text] }
patterns = plugin.matches
                 .select { |match| match[:regexp].is_a?(Regexp) }
                 .map { |match| match[:regexp] }

def matched?(texts, patterns, body)
  texts.any? { |text| body.include?(text) } || patterns.any? { |pattern| body.match?(pattern) }
end

# Exact bytes served by the real v1.14.0 and v1.15.0 Linux release binaries.
LANDING = "🧰 Hello, World! 🧰"
MCP_405 = '{"status":"Method Not Allowed","error":"toolbox does not support streaming in streamable HTTP transport"}'
GENERIC_HELLO = "Hello, World!"
OTHER_MCP_405 = '{"status":"Method Not Allowed","error":"streaming is not supported on this endpoint"}'
MENTIONS_TOOLBOX = '<html><title>Toolbox</title><p>A toolbox for developers.</p></html>'
HEALTHZ = '{"status":"ok"}'

# Four-element tuples match the shared harness: body, expected product,
# expected version, HTTP status. The /mcp marker is served with its real 405.
cases = {
  'real default landing greeting' => [LANDING, true, nil, 200],
  'real /mcp transport error' => [MCP_405, true, nil, 405],
  'generic hello world' => [GENERIC_HELLO, false, nil, 200],
  'other MCP server transport error' => [OTHER_MCP_405, false, nil, 405],
  'page that merely mentions a toolbox' => [MENTIONS_TOOLBOX, false, nil, 200],
  'healthz document' => [HEALTHZ, false, nil, 200],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matched?(texts, patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "Google MCP Toolbox: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Google MCP Toolbox", "mcp_toolbox.rb", cases, plugins_directory)
end
