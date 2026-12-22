# Behavioral check for the Lucee plugin's product-specific markers.
#
# Usage: ruby plugin_lucee_check.rb <plugins directory>
# Exits 1 if a genuine Lucee response does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

# Default Lucee Express welcome page: the title and the release banner.
PRODUCT_WELCOME = <<~HTML
  <!DOCTYPE html><html><head><title>Rapid web development with Lucee!</title></head>
  <body><h1>Welcome to Lucee 5.4.3.16 on your system!</h1></body></html>
HTML

# Fixed-build welcome page, used to exercise release extraction past the fix.
PRODUCT_WELCOME_FIXED = <<~HTML
  <!DOCTYPE html><html><head><title>Rapid web development with Lucee!</title></head>
  <body><h1>Welcome to Lucee 5.4.4.38 on your system!</h1></body></html>
HTML

# Missing-include page served by Lucee for a random missing .cfm file.
PRODUCT_ERROR = <<~HTML
  <!DOCTYPE html><html><head><title>Lucee 5.4.3.16 Error (missinginclude)</title></head>
  <body><div id="-lucee-err">Lucee 5.4.3.16 Error</div></body></html>
HTML

# Fixed-build missing-include page with the same product markers and release.
PRODUCT_ERROR_FIXED = <<~HTML
  <!DOCTYPE html><html><head><title>Lucee 5.4.4.38 Error (missinginclude)</title></head>
  <body><div id="-lucee-err">Lucee 5.4.4.38 Error</div></body></html>
HTML

# Administrator landing page: product title only, no release in the body.
PRODUCT_ADMIN = <<~HTML
  <!DOCTYPE html><html><head><title>Lucee Web Administrator</title></head>
  <body><h1>Lucee Web Administrator</h1><form></form></body></html>
HTML

# A real application deployed on Lucee exposes no Lucee marker on its landing page.
APPLICATION_LOOKALIKE = <<~HTML
  <!DOCTYPE html><html><head><title>Acme Store</title></head>
  <body><h1>Welcome to Acme</h1></body></html>
HTML

# A page that mentions Lucee without the product's own markers.
MENTION_LOOKALIKE = <<~HTML
  <!DOCTYPE html><html><head><title>Choosing a CFML engine</title></head>
  <body><p>Lucee is an open-source CFML engine. Compare Lucee and ColdFusion.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_lucee_check.rb <plugins directory>"
load File.join(plugins_directory, "lucee.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Lucee" unless plugin.name == "Lucee"
abort "expected website https://lucee.org/" unless plugin.website == "https://lucee.org/"

def evaluate(plugin, body)
  matched = plugin.matches.any? do |match|
    match[:text].is_a?(String) && body.include?(match[:text])
  end
  version = nil
  if plugin.passive
    plugin.instance_variable_set(:@body, body)
    passive_matches = plugin.instance_eval(&plugin.passive)
    matched ||= !passive_matches.empty?
    passive_matches.each { |match| version ||= match[:version] }
  end
  [matched, version]
end

cases = {
  "default welcome page" => [PRODUCT_WELCOME, true, "5.4.3.16"],
  "default welcome page 5.4.4.38" => [PRODUCT_WELCOME_FIXED, true, "5.4.4.38"],
  "missing-include error page" => [PRODUCT_ERROR, true, "5.4.3.16"],
  "missing-include error page 5.4.4.38" => [PRODUCT_ERROR_FIXED, true, "5.4.4.38"],
  "administrator landing page" => [PRODUCT_ADMIN, true, nil],
  "application landing page" => [APPLICATION_LOOKALIKE, false, nil],
  "Lucee mention only" => [MENTION_LOOKALIKE, false, nil],
}

def evaluate_cases(plugin, cases)
  failures = []
  cases.each do |name, (body, expected, expected_version)|
    matched, version = evaluate(plugin, body)
    failures << "#{name}: expected matched=#{expected}, got #{matched}" if matched != expected
    failures << "#{name}: expected version #{expected_version.inspect}, got #{version.inspect}" if version != expected_version
  end
  failures
end

# Self-check: a case whose match and version are both wrong must report both
# failures instead of only the last condition evaluated by the block.
self_check = {
  "deliberately wrong expectation" => [APPLICATION_LOOKALIKE, true, "9.9.9"],
}
self_check_failures = evaluate_cases(plugin, self_check)
unless self_check_failures.length == 2
  abort "self-check expected two failure messages, got #{self_check_failures.inspect}"
end

failures = evaluate_cases(plugin, cases)

if failures.empty?
  puts "plugin_lucee_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Lucee", "lucee.rb", cases, plugins_directory)
end
