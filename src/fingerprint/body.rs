use crate::types::TechMatch;

pub fn detect_from_body(body: &str) -> Vec<TechMatch> {
    if body.is_empty() {
        return Vec::new();
    }

    let b = body.to_lowercase();
    let mut matches = Vec::new();

    macro_rules! detect {
        ($pat:expr, $name:expr, $cat:expr, $score:expr) => {
            if b.contains($pat) {
                matches.push(TechMatch {
                    name: $name.to_string(),
                    version: None,
                    confidence: $score,
                    category: $cat.to_string(),
                });
            }
        };
    }

    detect!("wp-content/", "WordPress", "CMS", 85);
    detect!("wp-includes/", "WordPress", "CMS", 85);
    detect!("/sites/default/files/", "Drupal", "CMS", 80);
    detect!("drupal.settings", "Drupal", "CMS", 85);
    detect!("/media/jui/", "Joomla", "CMS", 80);
    detect!("generator\" content=\"ghost", "Ghost", "CMS", 90);

    detect!("mage.cookies", "Magento", "Ecommerce", 85);
    detect!("cdn.shopify.com", "Shopify", "Ecommerce", 95);
    detect!("woocommerce", "WooCommerce", "Ecommerce", 80);

    detect!("__next_data__", "Next.js", "JavaScript Framework", 90);
    detect!("_next/static/", "Next.js", "JavaScript Framework", 85);
    detect!("__nuxt__", "Nuxt.js", "JavaScript Framework", 90);
    detect!("___gatsby", "Gatsby", "JavaScript Framework", 90);
    detect!("react.development.js", "React", "JavaScript Framework", 85);
    detect!("data-reactroot", "React", "JavaScript Framework", 85);
    detect!("vue.min.js", "Vue.js", "JavaScript Framework", 85);
    detect!("data-v-", "Vue.js", "JavaScript Framework", 70);
    detect!("ng-version=", "Angular", "JavaScript Framework", 85);

    detect!(
        "google-analytics.com/analytics.js",
        "Google Analytics",
        "Analytics",
        95
    );
    detect!(
        "googletagmanager.com/gtm.js",
        "Google Tag Manager",
        "Tag Manager",
        95
    );
    detect!("gtag(", "Google Analytics", "Analytics", 80);

    detect!("jenkins ver.", "Jenkins", "CI/CD", 90);
    detect!("dashboard [jenkins]", "Jenkins", "CI/CD", 90);
    detect!("gitlab community edition", "GitLab", "DevOps", 95);
    detect!("prometheus_", "Prometheus", "Monitoring", 80);
    detect!(
        "\"tagline\":\"you know, for search\"",
        "Elasticsearch",
        "Search Engine",
        99
    );

    detect!("static.wixstatic.com", "Wix", "Website Builder", 99);
    detect!(
        "static1.squarespace.com",
        "Squarespace",
        "Website Builder",
        99
    );
    detect!("assets.website-files.com", "Webflow", "Website Builder", 99);

    detect!("intercomcdn.com", "Intercom", "Customer Support", 95);
    detect!("js.stripe.com", "Stripe", "Payment", 99);
    detect!("js.hs-scripts.com", "HubSpot", "Marketing", 95);
    detect!(
        "zendesk.com/embeddable_framework",
        "Zendesk",
        "Customer Support",
        95
    );

    detect!("csrfmiddlewaretoken", "Django", "Web Framework", 90);
    detect!("rails-ujs", "Ruby on Rails", "Web Framework", 90);
    detect!("data-turbo", "Ruby on Rails", "Web Framework", 80);
    detect!("__viewstate", "ASP.NET", "Web Framework", 90);

    let mut seen = std::collections::HashSet::new();
    matches.retain(|m| seen.insert(m.name.clone()));

    matches
}
