package org.sasanlabs.service.reports;

import org.apache.commons.text.StringEscapeUtils;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class SummaryView {

    @GetMapping(value = "/summary", produces = MediaType.TEXT_HTML_VALUE)
    public String summary(@RequestParam("title") String title) {
        String escaped = StringEscapeUtils.escapeHtml4(title);
        return "<section class=\"summary\"><h2>" + escaped + "</h2></section>";
    }
}
