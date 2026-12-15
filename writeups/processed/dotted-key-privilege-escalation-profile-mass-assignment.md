# How a Dotted Key Led to Privilege Escalation

- source: `medium`
- date: 2026-11-30

**source:** medium
**date:** 2026-11-30
**url:** https://medium.com/@dhaliaeid/how-a-dotted-key-led-to-privilege-escalation-18d26d5a2ab6
**entry point:** PUT /myprofile profile update (roles array field)
**precondition:** authenticated low-privilege account; privileged role ID observable in the app
**trust boundary:** user-controlled profile fields vs server-assigned roles
**bypass:** dotted-key addressing: send `roles.0` = <privileged role ID> in the profile update; the backend expands the dotted key into the nested array and assigns the role the direct field update refused
**proof method:** role appeared in the profile after the dotted-key update; an endpoint that returned 403 before returned 200 after; researcher notes it was a duplicate of an existing report
**fp trap:** a role showing in a profile response is not proof of privilege — here the 403 -> 200 change on a protected endpoint is the proof; dotted-key parsing varies by framework, so test the exact parser
**chain opportunity:** dotted-key mass assignment -> privileged role -> access to admin endpoints; same trick anywhere nested objects are built from dotted keys without an allow-list
**tags:** privilege-escalation, mass-assignment, medium
