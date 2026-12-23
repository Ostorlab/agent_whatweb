# Behavioral check for the Gitea plugin's product-specific markers.
#
# Usage: ruby plugin_gitea_check.rb <plugins directory>
# Exits 1 if a genuine Gitea landing does not match, a lookalike matches, or the
# footer release is not extracted.

require_relative "whatweb_plugin_stub"

AUTHOR = '<meta name="author" content="Gitea - Git with a cup of tea">'

GITEA_28_4_0 = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Powered by Gitea</a>
  <span>Version: 28.4.0</span></footer></body></html>
HTML

GITEA_28_5_0 = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Powered by Gitea</a>
  <span>Version:</span><span>28.5.0</span></footer></body></html>
HTML

FOOTER_FIRST = <<~HTML
  <!DOCTYPE html><html><head></head><body>
  <footer>Powered by Gitea <span>Version: 28.4.0</span></footer>
  #{AUTHOR}</body></html>
HTML

STRAY_VERSION = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <p>Powered by Gitea</p><p>PHP Version: 8.2.13</p>
  <footer>no release here</footer></body></html>
HTML

STRAY_COLON_LABEL = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <p>Powered by Gitea</p><p>PHP: 8.2.13</p>
  <footer>no release here</footer></body></html>
HTML

FAR_UNLABELED_VERSION = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer>Powered by Gitea</p><p></p><span></span><br><span>8.2.13</span></footer>
  </body></html>
HTML

LOCALIZED_FOOTER_FR = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Propulsé par Gitea</a>
  <span>Version: 28.4.0</span></footer></body></html>
HTML

LOCALIZED_FOOTER_ES = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Impulsado por Gitea</a>
  <span>Versión: 28.4.0</span></footer></body></html>
HTML

LOCALIZED_FOOTER_JA = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Powered by Gitea</a>
  <span>バージョン: 28.4.0</span></footer></body></html>
HTML

LEGACY_FOOTER_LINK = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a target="_blank" href="https://gitea.io">Propulsé par Gitea</a>
  <span>Version: 1.20.0</span></footer></body></html>
HTML

LOCALIZED_STRAY_VERSION = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Propulsé par Gitea</a></footer>
  <p>PHP Version: 8.2.13</p></body></html>
HTML

GITEA_REAL_FOOTER_28_4_0 = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer class="page-footer">
    <div class="left-links">
      <a target="_blank" href="https://about.gitea.com">Powered by Gitea</a>
      <span>
        Version:
        \t28.4.0
      </span>
    </div>
  </footer></body></html>
HTML

GITEA_ADMIN_FOOTER_28_4_0 = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer class="page-footer">
    <div class="left-links">
      <a target="_blank" href="https://about.gitea.com">Powered by Gitea</a>
      <span>
        Version:
        <a href="/-/admin/config">28.4.0</a>
      </span>
    </div>
  </footer></body></html>
HTML

FOOTER_WITHOUT_VERSION = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://about.gitea.com">Powered by Gitea</a></footer>
  </body></html>
HTML

MENTION_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Gitea hosting guide</title></head>
  <body>How to run Gitea Version: 28.4.0</body></html>
HTML

FORGEJO_LIKE = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://forgejo.org">Powered by Forgejo</a>
  <span>Version: 9.0.0</span></footer></body></html>
HTML

GOGS_LIKE = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <footer><a href="https://gogs.io">Powered by Gogs</a>
  <span>Version: 0.13.0</span></footer></body></html>
HTML

WHITESPACE_VERSION = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>
  <p>Powered by Gitea Version: 28.4.0</p></body></html>
HTML

REVERSED_META = <<~HTML
  <!DOCTYPE html><html><head>
  <meta content="Gitea - Git with a cup of tea" name="author">
  </head><body><footer><a href="https://about.gitea.com">Powered by Gitea</a>
  <span>Version: 28.4.0</span></footer></body></html>
HTML

AUTHOR_ONLY = <<~HTML
  <!DOCTYPE html><html><head>#{AUTHOR}</head><body>Gitea landing</body></html>
HTML

FOOTER_ONLY = <<~HTML
  <!DOCTYPE html><html><head></head><body>
  <footer>Powered by Gitea <span>Version: 28.4.0</span></footer></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_gitea_check.rb <plugins directory>"
load File.join(plugins_directory, "gitea.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Gitea" unless plugin.name == "Gitea"
abort "expected website https://gitea.com" unless plugin.website == "https://gitea.com"
abort "expected a passive block" if plugin.passive.nil?

def evaluate(plugin, body)
  context = Object.new
  context.instance_variable_set(:@body, body)
  context.instance_exec(&plugin.passive) || []
end

cases = {
  "Gitea 28.4.0" => [GITEA_28_4_0, true, "28.4.0"],
  "real Gitea 28.4.0 footer whitespace" => [GITEA_REAL_FOOTER_28_4_0, true, "28.4.0"],
  "real Gitea admin footer release link" => [GITEA_ADMIN_FOOTER_28_4_0, true, "28.4.0"],
  "Gitea 28.5.0 split version" => [GITEA_28_5_0, true, "28.5.0"],
  "footer before author meta" => [FOOTER_FIRST, true, "28.4.0"],
  "footer without version" => [FOOTER_WITHOUT_VERSION, true, nil],
  "stray Version after the anchor" => [STRAY_VERSION, true, nil],
  "single-token colon label after the anchor" => [STRAY_COLON_LABEL, true, nil],
  "unlabeled version beyond the tagged gap" => [FAR_UNLABELED_VERSION, true, nil],
  "localized French footer" => [LOCALIZED_FOOTER_FR, true, "28.4.0"],
  "localized Spanish footer and version label" => [LOCALIZED_FOOTER_ES, true, "28.4.0"],
  "localized Japanese version label" => [LOCALIZED_FOOTER_JA, true, "28.4.0"],
  "legacy gitea.io footer link" => [LEGACY_FOOTER_LINK, true, "1.20.0"],
  "localized footer with stray Version" => [LOCALIZED_STRAY_VERSION, true, nil],
  "whitespace-only version gap" => [WHITESPACE_VERSION, true, "28.4.0"],
  "reversed author meta attributes" => [REVERSED_META, true, "28.4.0"],
  "mention-only page" => [MENTION_ONLY, false, nil],
  "Forgejo-like page" => [FORGEJO_LIKE, false, nil],
  "Gogs-like page" => [GOGS_LIKE, false, nil],
  "author meta only" => [AUTHOR_ONLY, false, nil],
  "footer only" => [FOOTER_ONLY, false, nil],
}

failures = cases.filter_map do |name, (body, expected_product, expected_version)|
  matches = evaluate(plugin, body)
  actual_product = !matches.empty?
  actual_version = matches.filter_map { |match| match[:version] }.first
  if actual_product != expected_product
    "#{name}: expected product #{expected_product}, got #{actual_product}"
  elsif actual_version != expected_version
    "#{name}: expected version #{expected_version.inspect}, got #{actual_version.inspect}"
  end
end

if failures.empty?
  puts "plugin_gitea_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Gitea", "gitea.rb", cases, plugins_directory)
end
