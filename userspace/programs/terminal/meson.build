terminal_private_include = include_directories('private')

terminal_client = static_library('terminal_client',
	sources : files('lib/terminal.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, terminal_private_include],
	pic : false,
	install : false,
)

terminal_private_protocol_dep = declare_dependency(
	include_directories : terminal_private_include,
)

terminal_private_dep = declare_dependency(
	include_directories : terminal_private_include,
	link_with : terminal_client,
)

terminal_elf = executable(
	'terminal.elf',
	sources : files(
		'src/bootstrap.c',
		'src/glyph_cache.c',
		'src/input.c',
		'src/main.c',
		'src/server.c',
		'src/terminal.c',
	),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, terminal_private_include],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	dependencies : [userspace_freetype_dep, input_manager_dep, text_input_dep],
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += terminal_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'terminal_input',
		'sources': files('test/input.c'),
		'include_directories': [include_directories('src'), terminal_private_include],
		'dependencies': [text_input_protocol_dep, input_manager_protocol_dep, test_display_mock_dep],
		'c_args': ['-ffunction-sections', '-fdata-sections'],
		'link_args': ['-Wl,--gc-sections'],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'terminal_server',
		'sources': files('test/server.c'),
		'include_directories': [include_directories('src'), terminal_private_include],
		'dependencies': [test_display_mock_dep],
		'c_args': ['-ffunction-sections', '-fdata-sections'],
		'link_args': ['-Wl,--gc-sections'],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'terminal_stream_access',
		'sources': files('test/stream_access.c'),
		'include_directories': [include_directories('src'), terminal_private_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'terminal_bootstrap',
		'sources': files('test/bootstrap.c', 'src/bootstrap.c'),
		'include_directories': [include_directories('src'), terminal_private_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
