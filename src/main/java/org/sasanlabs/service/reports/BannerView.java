package org.sasanlabs.service.reports;

import org.apache.commons.text.StringEscapeUtils;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class BannerView {

    private static final String TEMPLATE = "<header class=\"banner\"><h1>%s</h1></header>";

    @GetMapping(value = "/banner", produces = MediaType.TEXT_HTML_VALUE)
    public String banner(@RequestParam("title") String title) {
        return String.format(TEMPLATE, StringEscapeUtils.escapeHtml4(title));
    }
}
