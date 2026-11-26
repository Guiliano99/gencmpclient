"""Generate default-feature C headers from the existing CMake templates."""

def _default_config_header_impl(ctx):
    out = ctx.outputs.out
    ctx.actions.expand_template(
        template = ctx.file.template,
        output = out,
        substitutions = {
            "#cmakedefine " + macro: "/* #undef " + macro + " */"
            for macro in ctx.attr.unset_macros
        },
    )
    return [DefaultInfo(files = depset([out]))]

default_config_header = rule(
    implementation = _default_config_header_impl,
    attrs = {
        "out": attr.output(mandatory = True),
        "template": attr.label(allow_single_file = [".in"], mandatory = True),
        "unset_macros": attr.string_list(mandatory = True),
    },
)
