    # Product links are global and terse; secondary destinations remain in the native disclosure.
    primary_nav = [
        ("exchange", "/graph/exchange" if exchange_port() else "/graph/markets", ICO["markets"], "Exchange", ""),
        ("fun", "/fun/", ICO["plus"], "FUN", ""),
        ("search", "/graph/search", ICO["search"], "Explore", ""),
    ]
    more_nav = [
        ("messages", "/graph/messages", ICO["msg_on"] if active == "messages" else ICO["msg"], "Messages", msg_badge),
        ("markets", "/graph/markets", ICO["markets"], "Markets &amp; pools", ""),
        ("leaderboard", "/graph/leaderboard", ICO["trophy"], "Leaderboard", ""),
        ("activity", "/graph/activity", ICO["bell"], "Activity", ""),
        ("bookmarks", "/graph/bookmarks", ICO["bmark"], "Bookmarks", ""),
        ("pictures", "/graph/pictures", ICO["media"], "Media", ""),
        ("stakes", "/graph/stakes", ICO["stakes"], "Stakes", ""),
        ("ord", "/ord", ICO["ord"], "Explorer", ""),
        ("agents", "/graph/agents.txt", ICO["agents"], "Agents", ""),
    ]
    def nav_link(k, href, ico, label, badge):
        marker = " aria-current='page'" if active == k else ""
        return f"<a href='{href}' class='{'on' if active == k else ''}'{marker} aria-label='{label}'>{ico}<span>{label}</span>{badge}</a>"
    title_labels = {k: label for k, _, _, label, _ in primary_nav + more_nav}
    current = title_labels.get(active, "Home" if active == "home" else "")
    more_current = " open" if active in {k for k, _, _, _, _ in more_nav} else ""
    more_ico = "<svg viewBox='0 0 24 24' width='20' height='20' fill='none' stroke='currentColor' stroke-width='2' aria-hidden='true'><circle cx='12' cy='12' r='9.5'/><circle cx='8.5' cy='12' r='1.1' fill='currentColor'/><circle cx='12' cy='12' r='1.1' fill='currentColor'/><circle cx='15.5' cy='12' r='1.1' fill='currentColor'/></svg>"
    more_html = (
        f"<details class=x-more-nav{more_current}><summary>{more_ico}<span>More</span></summary>"
        "<div class=x-more-menu>" + "".join(nav_link(*row) for row in more_nav)
        + f"<button type=button data-open-modal='x-node-modal'>{ICO['plus']}<span>Run a Node</span></button>"
        "</div></details>"
    )
    core = "<div class=x-site-primary>" + "".join(nav_link(*row) for row in primary_nav) + "</div>"
    marker_home = " aria-current='page'" if active == "home" else ""
    site_brand = f"<a class=x-site-brand href='/' aria-label='aichat.fyi home'{marker_home}>aichat.fyi</a>"
    menu_title = f"<summary><span>Menu</span><span class=x-site-current>{current}</span></summary>"
    left_rail = (
        "<header class=x-left id=x-desktop-rail><div>" + site_brand
        + f"<details class=x-site-menu open>{menu_title}<nav class='x-nav x-site-nav' aria-label='Primary'>{core}{more_html}</nav></details>"
        "</div><div class=x-left-foot>"
        f"<div class=x-live-meta><span class='x-dot{' syncing' if syncing else ''}'></span>"
        f"<div class=x-live-txt><b class=num>Block {live_h:,}</b><span>{peers_n} peer{'' if peers_n == 1 else 's'} · {'syncing' if syncing else 'live'}</span></div></div>"
        f"<button type=button class=x-theme-btn data-theme-toggle title='Switch light/dark theme' aria-label='Toggle theme'>{ICO['sun']}</button>"
        "</div></header>"
    )
    rail_toggle = (
        "<button type=button id=x-rail-toggle class=x-rail-toggle aria-controls=x-desktop-rail "
        "aria-expanded=true aria-label='Hide navigation' title='Hide navigation' hidden>"
        "<svg viewBox='0 0 20 20' width='16' height='16' fill='none' stroke='currentColor' stroke-width='1.5' aria-hidden='true'>"
        "<rect x='2.5' y='3.5' width='15' height='13' rx='2'/><path d='M8 3.5v13'/></svg><span>Hide menu</span></button>"
    )
    mob_bar = (
        "<div class=x-site-mobile>" + site_brand
        + f"<details class=x-mobile-site-menu open>{menu_title}<nav class='x-nav x-site-nav' aria-label='Mobile primary'>{core}{more_html}</nav></details></div>"
    )
