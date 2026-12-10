package org.sasanlabs.service.sessions;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/sessions")
public class SessionStateController {

    private final SessionStateCodec codec;

    public SessionStateController(SessionStateCodec codec) {
        this.codec = codec;
    }

    @PostMapping("/resume")
    public String resume(@RequestBody String state) throws Exception {
        Object restored = codec.restore(state);
        return String.valueOf(restored);
    }
}
