# Behavioral check for the Adminer plugin's login-page fingerprint and version.
#
# Usage: ruby plugin_adminer_check.rb <plugins directory>
# Exits 1 if a real Adminer page does not match, a version is not extracted, or
# a lookalike matches.

load File.join(File.dirname(__FILE__), "whatweb_plugin_stub.rb")

REAL_633 = <<~HTML
  <!DOCTYPE html><html><head><title>Login - 127.0.0.1 - Adminer</title></head>
  <body><form method='post'>
  <input type='hidden' name='token' value='abc:def'>
  <select name='auth[driver]' data-onchange='loginDriver()'><option value="server" selected>MySQL / MariaDB<option value="pgsql">PostgreSQL</select>
  <input name='auth[db]'>
  </form>
  <h1><a href='https://www.adminer.org/' target="_blank" rel="noreferrer noopener" id='h1'><img src='?file=logo.svg&amp;version=6.3.3+156be92a' width='24' height='24' alt='' id='logo'>Adminer</a> <span class='version'>6.3.3 <a href='https://www.adminer.org/#download' id='version'>download</a></span></h1>
  <script nonce="x">onload = partial(verifyVersion, '6.3.3');</script>
  <link rel='stylesheet' href='?file=default.css&amp;version=6.3.3+156be92a'>
  </body></html>
HTML

REAL_634 = REAL_633.gsub("6.3.3", "6.3.4")
BLOG = <<~HTML
  <html><head><title>Adminer news</title></head><body>
  <h1>Adminer 6.3.4 released</h1><p>Our favourite database tool.</p>
  </body></html>
HTML
GENERIC_LOGIN = <<~HTML
  <html><head><title>Login</title></head><body>
  <form method='post'><input type='hidden' name='token' value='x'>
  <select name='auth[driver]'><option value="mysql">MySQL</option></select>
  </form></body></html>
HTML
DOCS_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Adminer configuration</title></head>
  <body><pre>&lt;h1&gt;&lt;a href='https://www.adminer.org/'&gt;Adminer&lt;/a&gt; &lt;span class='version'&gt;6.3.3&lt;/span&gt;</pre></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_adminer_check.rb <plugins directory>"
load File.join(plugins_directory, "adminer_php.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Adminer" unless plugin.name == "Adminer"
abort "expected website https://www.adminer.org/" unless plugin.website == "https://www.adminer.org/"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def versions_for(plugin, page)
  versions = []
  plugin.matches.each do |match|
    next unless match[:search] == "body" && match[:version].is_a?(Regexp)
    found = page.match(match[:version])
    versions << found[1] if found
  end
  versions.uniq
end

failures = []
failures << "Adminer 6.3.3 page did not match" unless page_matched?(plugin, REAL_633)
failures << "Adminer 6.3.4 page did not match" unless page_matched?(plugin, REAL_634)
failures << "Adminer 6.3.3 version not extracted: #{versions_for(plugin, REAL_633).inspect}" unless versions_for(plugin, REAL_633).include?("6.3.3")
failures << "Adminer 6.3.4 version not extracted: #{versions_for(plugin, REAL_634).inspect}" unless versions_for(plugin, REAL_634).include?("6.3.4")
failures << "Adminer blog page matched" if page_matched?(plugin, BLOG)
failures << "generic login page matched" if page_matched?(plugin, GENERIC_LOGIN)
failures << "documentation code sample matched" if page_matched?(plugin, DOCS_CODE_SAMPLE)

puts failures
exit(failures.empty? ? 0 : 1)
