package org.sasanlabs.service.reports;

import org.apache.commons.text.StringEscapeUtils;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class GreetingController {

    @GetMapping(value = "/greeting", produces = MediaType.TEXT_HTML_VALUE)
    public String greeting(@RequestParam("name") String name) {
        String escaped = StringEscapeUtils.escapeEcmaScript(name);
        return "<div class=\"greeting\">Hello " + escaped + "</div>";
    }
}
