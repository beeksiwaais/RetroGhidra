package retro;

import java.io.IOException;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public abstract class RetroProgramWrapperLoader extends AbstractProgramWrapperLoader {

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		load(settings.provider(), settings.loadSpec(), settings.options(), program, settings.monitor(),
			settings.log());
	}

	protected abstract void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException;
}
