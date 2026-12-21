# Behavioral check for the Wallos landing markers and version extraction.
#
# Usage: ruby plugin_wallos_check.rb <plugins directory>
# Exits 1 if a genuine Wallos landing does not match, the release is not
# extracted, or a lookalike matches.

require_relative "whatweb_plugin_stub"

PRODUCT_5_11_2 = <<~HTML
  <!DOCTYPE html>
  <html dir="ltr">
  <head>
      <meta charset="UTF-8">
      <meta name="apple-mobile-web-app-title" content="Wallos">
      <title>Wallos - Subscription Tracker</title>
      <link rel="stylesheet" href="styles/theme.css?v5.11.2">
      <link rel="manifest" href="manifest.php">
  </head>
  <body>
      <aside class="auth-brand" aria-hidden="true">
          <div class="auth-brand-logo"></div>
          <div class="auth-brand-text">Wallos</div>
          <div class="auth-brand-footer">Wallos &mdash; Subscription Tracker</div>
      </aside>
  </body>
  </html>
HTML

PRODUCT_5_11_3 = PRODUCT_5_11_2.sub("v5.11.2", "v5.11.3")

LOGIN_5_11_2 = PRODUCT_5_11_2.sub(
  "<body>", '<body><form><input type="password" name="password"></form>'
)

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Wallos - Subscription Tracker</title></head>
  <body><h1>Wallos</h1><p>Subscription tracker documentation.</p></body></html>
HTML

TITLE_AND_META_ONLY = <<~HTML
  <!doctype html><html><head>
  <meta name="apple-mobile-web-app-title" content="Wallos">
  <title>Wallos - Subscription Tracker</title>
  </head><body><div class="auth-brand-text">Wallos</div></body></html>
HTML

TITLE_THEME_AND_BRAND_NO_META = <<~HTML
  <!doctype html><html><head>
  <title>Wallos - Subscription Tracker</title>
  <link rel="stylesheet" href="styles/theme.css?v1.2.3">
  </head><body><div class="auth-brand-text">Wallos</div></body></html>
HTML

META_THEME_AND_BRAND_WRONG_TITLE = <<~HTML
  <!doctype html><html><head>
  <meta name="apple-mobile-web-app-title" content="Wallos">
  <title>Wallos - Documentation</title>
  <link rel="stylesheet" href="styles/theme.css?v1.2.3">
  </head><body><div class="auth-brand-text">Wallos</div></body></html>
HTML

PRODUCT_WITH_EARLIER_UNVERSIONED_THEME = <<~HTML
  <!doctype html><html><head>
  <title>Wallos - Subscription Tracker</title>
  <meta name="apple-mobile-web-app-title" content="Wallos">
  <link rel="stylesheet" href="styles/theme.css?1.0.0">
  <link rel="stylesheet" href="styles/theme.css?v5.11.2">
  </head><body><div class="auth-brand-text">Wallos</div></body></html>
HTML

TITLE_META_AND_THEME_NO_BRAND = <<~HTML
  <!doctype html><html><head>
  <meta name="apple-mobile-web-app-title" content="Wallos">
  <title>Wallos - Subscription Tracker</title>
  <link rel="stylesheet" href="styles/theme.css?v1.2.3">
  </head><body><p>Subscription tracker documentation.</p></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Subscription Tracker</title>
  <link rel="stylesheet" href="styles/theme.css?v1.2.3"></head>
  <body><div class="auth-brand-text">Acme</div></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_wallos_check.rb <plugins directory>"
load File.join(plugins_directory, "wallos.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Wallos" unless plugin.name == "Wallos"
abort "expected website https://github.com/ellite/Wallos" unless plugin.website == "https://github.com/ellite/Wallos"

identity = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }
version_matches = plugin.matches.select { |match| match[:version].is_a?(Regexp) }
abort "expected at least one regexp identity matcher" if identity.empty?
abort "expected at least one version matcher" if version_matches.empty?

cases = {
  "Wallos 5.11.2 with earlier unversioned theme link" => [PRODUCT_WITH_EARLIER_UNVERSIONED_THEME, true, "5.11.2"],
  "Wallos 5.11.2 registration" => [PRODUCT_5_11_2, true, "5.11.2"],
  "Wallos 5.11.3 registration" => [PRODUCT_5_11_3, true, "5.11.3"],
  "Wallos 5.11.2 login" => [LOGIN_5_11_2, true, "5.11.2"],
  "title only" => [TITLE_ONLY, false, nil],
  "title and meta only" => [TITLE_AND_META_ONLY, false, nil],
  "title, meta and theme without brand" => [TITLE_META_AND_THEME_NO_BRAND, false, nil],
  "title, theme and brand without meta" => [TITLE_THEME_AND_BRAND_NO_META, false, nil],
  "wrong title with meta, theme and brand" => [META_THEME_AND_BRAND_WRONG_TITLE, false, nil],
  "other product" => [OTHER_PRODUCT, false, nil],
}

def version_for(matches, page)
  match = matches.find { |candidate| page.match?(candidate[:version]) }
  return nil if match.nil?

  hit = page.match(match[:version])
  hit.nil? ? nil : hit[1]
end

failures = cases.filter_map do |name, (body, expected_product, expected_version)|
  actual_product = (identity + version_matches).any? do |match|
    pattern = match[:regexp] || match[:version]
    body.match?(pattern)
  end
  if actual_product != expected_product
    "#{name}: expected product #{expected_product}, got #{actual_product}"
  elsif expected_version && version_for(version_matches, body) != expected_version
    "#{name}: expected version #{expected_version}, got #{version_for(version_matches, body).inspect}"
  end
end

if failures.empty?
  puts "plugin_wallos_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Wallos", "wallos.rb", cases, plugins_directory)
end
