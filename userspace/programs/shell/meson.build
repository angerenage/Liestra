shell_elf = executable('shell.elf',
	sources : files(
		'src/command.c',
		'src/command_target.c',
		'src/parse.c',
		'src/redirect.c',
		'src/pipe.c',
		'src/pipeline.c',
		'src/editor.c',
		'src/filesystem.c',
		'src/input.c',
		'src/main.c',
		'src/program.c',
		'src/shell.c',
		'src/tty.c',
	),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [loader_dep, tty_session_dep, vfs_dep, identity_manager_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += shell_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'shell_command_target',
		'sources': files('test/command_target.c', 'src/command_target.c'),
		'include_directories': [include_directories('src')],
		'dependencies': [tty_session_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
	hosted_test_suites += [{
		'name': 'shell_tty',
		'sources': files('test/tty.c', 'src/tty.c'),
		'include_directories': [include_directories('src')],
		'dependencies': [tty_session_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
